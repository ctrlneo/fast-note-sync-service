package config

// UserConfig user configuration
// UserConfig 用户配置
type UserConfig struct {
	// RegisterIsEnable whether registration is enabled
	// RegisterIsEnable 注册是否启用
	RegisterIsEnable bool `yaml:"register-is-enable"`
	// AdminUID admin UID, 0 means no administrator is designated (fail-closed)
	// AdminUID 管理员 UID，0 表示未指定管理员（默认拒绝管理员接口）
	AdminUID int `yaml:"admin-uid" default:"0"`
}
