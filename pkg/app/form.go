package app

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	ut "github.com/go-playground/universal-translator"
	"github.com/go-playground/validator/v10"
	"github.com/haierkeys/fast-note-sync-service/pkg/json"
)

// MaxJSONBodyBytes caps JSON request body reads for parameter inspection and binding
// to prevent unbounded memory allocation on oversized JSON payloads.
const MaxJSONBodyBytes int64 = 16 << 20 // 16 MiB

type oversizedBodyReader struct {
	limit int64
}

func (r *oversizedBodyReader) Read([]byte) (int, error) {
	return 0, &http.MaxBytesError{Limit: r.limit}
}

func (r *oversizedBodyReader) Close() error { return nil }

type ValidError struct {
	Key     string
	Message string
}

type ValidErrors []*ValidError

func (v *ValidError) Error() string {
	return v.Message
}

func (v *ValidError) Field() string {
	return v.Key
}

func (v *ValidError) Map() map[string]string {
	return map[string]string{v.Key: v.Message}
}

func (v ValidErrors) Error() string {
	return strings.Join(v.Errors(), ",")
}

func (v ValidErrors) Errors() []string {
	var errs []string
	for _, err := range v {
		errs = append(errs, err.Error())
	}

	return errs
}

func (v ValidErrors) ErrorsToString() string {
	var errs []string
	for _, err := range v {
		errs = append(errs, err.Error())
	}

	return strings.Join(errs, ",")
}

func (v ValidErrors) Maps() []map[string]string {
	var maps []map[string]string
	for _, err := range v {
		maps = append(maps, err.Map())
	}

	return maps
}

func (v ValidErrors) MapsToString() string {
	maps := v.Maps()
	re, _ := json.Marshal(maps)
	return string(re)
}

// bindableBodyContentType reports whether the request carries a body whose declared
// Content-Type the current binder will actually parse.
func bindableBodyContentType(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return true
	}
	if c.Request.ContentLength == 0 {
		return true
	}
	switch c.ContentType() {
	case binding.MIMEJSON,
		binding.MIMEXML, binding.MIMEXML2,
		binding.MIMEPROTOBUF,
		binding.MIMEMSGPACK, binding.MIMEMSGPACK2,
		binding.MIMEYAML,
		binding.MIMETOML,
		binding.MIMEPOSTForm,
		binding.MIMEMultipartPOSTForm:
		return true
	}
	return false
}

// BindAndValid bind request parameters and perform validation, supporting multiple languages
// BindAndValid 绑定请求参数并进行验证，支持多语言
func BindAndValid(c *gin.Context, obj interface{}) (bool, ValidErrors) {
	var errs ValidErrors

	if !bindableBodyContentType(c) {
		errs = append(errs, &ValidError{
			Key:     "Content-Type",
			Message: "unsupported Content-Type for request body, use application/json (#kvpac-suxu2)",
		})
		return false, errs
	}

	if c.Request != nil && c.Request.Body != nil && strings.Contains(c.ContentType(), "application/json") {
		if _, alreadyOversized := c.Request.Body.(*oversizedBodyReader); !alreadyOversized {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxJSONBodyBytes)
		}
	}

	// Use global validator for validation
	// 使用全局验证器进行验证
	if err := c.ShouldBind(obj); err != nil {
		// If verification fails, check error type
		// 如果验证失败，检查错误类型
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			errs = append(errs, &ValidError{
				Key:     "body",
				Message: "request body too large",
			})
			return false, errs
		}
		if validationErrors, ok := err.(validator.ValidationErrors); ok {
			// Get translator
			// 获取翻译器
			v := c.Value("trans")
			trans := v.(ut.Translator)

			// Iterate through validation errors and translate them
			// 遍历验证错误并进行翻译
			for _, validationErr := range validationErrors {
				translatedMsg := validationErr.Translate(trans) // 翻译错误消息
				errs = append(errs, &ValidError{
					Key:     validationErr.Field(),
					Message: translatedMsg,
				})
			}
		}

		return false, errs // Return validation error // 返回验证错误
	}

	// Defense-in-depth: enforce token vault allowlist against the actually bound DTO Vault field
	// 纵深防御：对实际绑定到 DTO 的 Vault 字段二次校验白名单，防止 Query/Body 参数污染绕过中间件
	if p, ok := PrincipalFromGin(c); ok && p.HasVaultRestriction() {
		if boundVault := extractBoundVaultField(obj); boundVault != "" && !p.CanAccessVault(boundVault) {
			errs = append(errs, &ValidError{
				Key:     "vault",
				Message: "Vault access restricted: " + boundVault,
			})
			return false, errs
		}
	}

	return true, nil // Binding and validation both succeeded, returns true // 绑定和验证都成功，返回 true
}

func extractBoundVaultField(obj interface{}) string {
	if obj == nil {
		return ""
	}
	v := reflect.ValueOf(obj)
	for v.Kind() == reflect.Ptr {
		if v.IsNil() {
			return ""
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return ""
	}
	f := v.FieldByName("Vault")
	if f.IsValid() && f.Kind() == reflect.String {
		return f.String()
	}
	return ""
}

// RequestParamValues extracts all non-empty values for key across URL query, form body, and JSON body
// (with case-insensitive key matching on query/JSON) without consuming the request body stream.
// RequestParamValues 从 Query、Form 和 JSON Body 提取指定键的全部非空值（不消费请求体），用于防参数污染校验。
func RequestParamValues(c *gin.Context, key string) []string {
	values, _ := RequestParamValuesChecked(c, key)
	return values
}

// RequestParamValuesChecked behaves like RequestParamValues but also returns an error when
// parsing the request body fails due to size limits (http.MaxBytesError), allowing auth
// middleware to fail closed immediately on oversized multipart/form/JSON payloads.
func RequestParamValuesChecked(c *gin.Context, key string) ([]string, error) {
	var values []string
	seen := make(map[string]struct{})
	add := func(v string) {
		if v == "" {
			return
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			values = append(values, v)
		}
	}

	if c.Request != nil && c.Request.URL != nil {
		for qk, qvs := range c.Request.URL.Query() {
			if strings.EqualFold(qk, key) {
				for _, qv := range qvs {
					add(qv)
				}
			}
		}
	}

	ct := c.ContentType()
	if c.Request != nil && strings.Contains(ct, "multipart/form-data") {
		if err := c.Request.ParseMultipartForm(32 << 20); err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				return nil, err
			}
		}
		if v := c.PostForm(key); v != "" {
			add(v)
		}
	} else if c.Request != nil && strings.Contains(ct, "application/x-www-form-urlencoded") {
		if err := c.Request.ParseForm(); err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				return nil, err
			}
		}
		if v := c.PostForm(key); v != "" {
			add(v)
		}
	}

	if c.Request != nil && strings.Contains(ct, "application/json") && c.Request.Body != nil {
		origBody := c.Request.Body
		bodyBytes, err := io.ReadAll(io.LimitReader(origBody, MaxJSONBodyBytes+1))
		if err != nil {
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				return nil, err
			}
		} else {
			if int64(len(bodyBytes)) > MaxJSONBodyBytes {
				// Fail-closed: replace the body with an oversized reader so downstream
				// binding refuses the payload instead of bypassing vault inspection.
				_ = origBody.Close()
				c.Request.Body = &oversizedBodyReader{limit: MaxJSONBodyBytes}
				return nil, &http.MaxBytesError{Limit: MaxJSONBodyBytes}
			}
			c.Request.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
			var bodyObj map[string]interface{}
			if err := json.Unmarshal(bodyBytes, &bodyObj); err == nil {
				for bk, val := range bodyObj {
					if !strings.EqualFold(bk, key) || val == nil {
						continue
					}
					switch valType := val.(type) {
					case string:
						add(valType)
					case float64:
						add(strconv.FormatFloat(valType, 'f', -1, 64))
					case bool:
						add(strconv.FormatBool(valType))
					default:
						add(fmt.Sprintf("%v", val))
					}
				}
			}
		}
	}

	return values, nil
}

// RequestParam extracts the specified parameter from the request without consuming or breaking the request body stream.
// RequestParam 从请求中提取指定参数（支持 Query、Form、JSON Body），且不消费或破坏请求体流。
func RequestParam(c *gin.Context, key string) string {
	vals := RequestParamValues(c, key)
	if len(vals) > 0 {
		return vals[0]
	}
	return ""
}
