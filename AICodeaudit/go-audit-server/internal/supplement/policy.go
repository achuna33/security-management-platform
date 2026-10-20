package supplement

import (
	"context"
	"strconv"
	"strings"

	"com.codeaudit/go-audit-server/internal/config"
)

// Policy 补码开关策略(对应 Java 侧历史 SupplementInDifyPolicy；
// 配置键名沿用历史遗留键 ai.audit.supplement-in-dify*，语义为“补码在进程内提供”)。
//
// 生效规则:
//   - ai.audit.supplement-in-dify=true → 全项目开启
//   - 全局 false 且白名单非空 → 仅白名单 projectId 开启
//   - 全局 false 且白名单空 → 全部关闭(建设期默认)
type Policy struct {
	reader *config.Reader
}

// NewPolicy 按配置读取器构造;每次判定即时读配置(便于不重启切换灰度)。
func NewPolicy(reader *config.Reader) *Policy {
	return &Policy{reader: reader}
}

// GloballyEnabled 全局开关。
func (p *Policy) GloballyEnabled() bool {
	return p.reader.ReadBool(context.Background(), config.KeySupplementInProcess, false)
}

// HasProjectAllowlist 白名单是否非空。
func (p *Policy) HasProjectAllowlist() bool {
	return len(p.parseAllowlist()) > 0
}

// IsEnabled 项目级生效判定;projectID 为 0(未知)仅全局开启时放行。
func (p *Policy) IsEnabled(projectID int64) bool {
	if p.GloballyEnabled() {
		return true
	}
	if projectID == 0 {
		return false
	}
	for _, id := range p.parseAllowlist() {
		if id == projectID {
			return true
		}
	}
	return false
}

// parseAllowlist 解析逗号分隔的项目 ID 白名单;非法 token 跳过。
func (p *Policy) parseAllowlist() []int64 {
	raw := strings.TrimSpace(p.reader.ReadValue(context.Background(),
		config.KeySupplementInProcessProjectID, ""))
	if raw == "" {
		return nil
	}
	var ids []int64
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		if id, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	return ids
}
