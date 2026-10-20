// Package config 对应 Java 侧 EnvConfig 的读取顺序：
// 进程属性(flag/配置文件) → 环境变量 → env_variables 表(接口注入,一期可不接) → 默认值。
package config

import (
	"context"
	"strconv"
	"strings"
)

// EnvVariableSource 对应 env_variables 表读取(仅 enabled 行);nil 表示未接库。
type EnvVariableSource interface {
	Lookup(ctx context.Context, key string) (string, bool)
}

// Reader 配置读取器;读取顺序与 Java EnvConfig.readValue 一致。
type Reader struct {
	props map[string]string
	env   func(string) string
	db    EnvVariableSource
}

// New 构造读取器。props 可为 nil;env 缺省 os.Getenv。
func New(props map[string]string, env func(string) string, db EnvVariableSource) *Reader {
	if env == nil {
		env = func(string) string { return "" }
	}
	return &Reader{props: props, env: env, db: db}
}

// ReadValue 按 props → env(原键) → env(大写下划线别名) → env_variables → def 顺序取值。
func (r *Reader) ReadValue(ctx context.Context, key, def string) string {
	if v, ok := r.props[key]; ok && strings.TrimSpace(v) != "" {
		return v
	}
	if v := r.env(key); strings.TrimSpace(v) != "" {
		return v
	}
	if v := r.env(r.envAlias(key)); strings.TrimSpace(v) != "" {
		return v
	}
	if r.db != nil {
		if v, ok := r.db.Lookup(ctx, key); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return def
}

// ReadInt 读整型配置;解析失败回退默认值。
func (r *Reader) ReadInt(ctx context.Context, key string, def int) int {
	raw := strings.TrimSpace(r.ReadValue(ctx, key, ""))
	if raw == "" {
		return def
	}
	if v, err := strconv.Atoi(raw); err == nil {
		return v
	}
	return def
}

// ReadBool 读布尔配置;仅 "true"(大小写不敏感)为真,与 Spring 松散绑定语义近似。
func (r *Reader) ReadBool(ctx context.Context, key string, def bool) bool {
	raw := strings.TrimSpace(r.ReadValue(ctx, key, ""))
	if raw == "" {
		return def
	}
	return strings.EqualFold(raw, "true")
}

// 补码域配置键(Spring 属性名与环境变量名同键)。
//
// KeySupplementInProcess* 的字符串值沿用历史遗留键名 ai.audit.supplement-in-dify*
// (历史键名，保留以兼容存量配置文件与部署环境变量；语义已改为“补码在进程内提供”)。
const (
	KeySupplementTokenTTLSeconds    = "ai.audit.supplement-token-ttl-seconds"
	KeySupplementTokenSecret        = "ai.audit.supplement-token-secret"
	KeySupplementInProcess          = "ai.audit.supplement-in-dify"
	KeySupplementInProcessProjectID = "ai.audit.supplement-in-dify-project-ids"
)

// 便于部署侧用环境变量风格覆盖的同义键(大写下划线)。
func (r *Reader) envAlias(key string) string {
	return strings.ToUpper(strings.NewReplacer(".", "_", "-", "_").Replace(key))
}
