package config

// UserConfig user configuration
// UserConfig 用户配置
type UserConfig struct {
	// PasswordLoginIsEnable defaults to true; a pointer preserves explicit false across defaults.Set.
	PasswordLoginIsEnable *bool `yaml:"password-login-is-enable" default:"true"`
	// RegisterIsEnable whether registration is enabled
	// RegisterIsEnable 注册是否启用
	RegisterIsEnable bool `yaml:"register-is-enable"`
	// AdminUID admin UID, 0 means no administrator is designated (fail-closed)
	// AdminUID 管理员 UID，0 表示未指定管理员（默认拒绝管理员接口）
	AdminUID int `yaml:"admin-uid" default:"0"`
}

// PasswordLoginEnabled treats an absent option as enabled for backward compatibility.
func (c UserConfig) PasswordLoginEnabled() bool {
	return c.PasswordLoginIsEnable == nil || *c.PasswordLoginIsEnable
}
