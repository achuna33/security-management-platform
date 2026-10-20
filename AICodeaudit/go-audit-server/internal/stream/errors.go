package stream

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

func jsonUnmarshal(raw []byte, out *map[string]any) error {
	return json.Unmarshal(raw, out)
}

// sortedKeys deep 扫描的确定性遍历序(Java 按fastjson2内部序,此处取键序,结果集一致)。
func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

var noProviderPattern = regexp.MustCompile(
	`(?i)Model\s*id\s*:\s*([^,\n\r"]+)\s*,?\s*has no provider supported`)

// HumanizeModelError 将网关 / 模型供应商原始错误转为用户可读说明
// (与 Java humanizeModelError 逐字一致;文案是前端契约,禁止改写)。
// 无法识别的原文原样返回(空串保持为空)。
func HumanizeModelError(raw string) string {
	if raw == "" {
		return ""
	}
	text := strings.TrimSpace(raw)
	if text == "" {
		return ""
	}
	lower := strings.ToLower(text)

	if m := noProviderPattern.FindStringSubmatch(text); m != nil {
		modelID := strings.TrimSpace(m[1])
		return "当前选用的模型「" + modelID + "」在 Dify 中没有可用的模型供应商。" +
			"请到「模型配置」更换已接入的模型，或在 Dify 控制台为该模型启用对应供应商并核对 API Key。"
	}
	if strings.Contains(lower, "has no provider supported") {
		return "当前选用的模型在 Dify 中没有可用的模型供应商。" +
			"请到「模型配置」更换已接入的模型，或在 Dify 控制台检查供应商与 API Key。"
	}
	if strings.Contains(lower, "invalid_api_key") || strings.Contains(lower, "incorrect api key") ||
		(strings.Contains(lower, "authentication") && strings.Contains(lower, "api")) {
		return "模型供应商 API Key 无效或未配置，请在 Dify 控制台检查对应供应商凭证。"
	}
	if IsQuotaExhaustedMessage(text) {
		return "模型供应商余额不足或无可用资源包（GLM 错误码 1113），请充值或更换模型后重试。"
	}
	if strings.Contains(lower, "model_not_found") ||
		(strings.Contains(lower, "the model") && strings.Contains(lower, "does not exist")) ||
		(strings.Contains(lower, "does not exist") && strings.Contains(lower, "model")) {
		return "指定的模型不存在或未开通，请在「模型配置」中更换可用模型。"
	}
	if IsRateLimitMessage(text) {
		return "模型调用触发限流，请稍后重试或降低并发。"
	}
	if strings.HasPrefix(text, "工作流执行失败") {
		detail := strings.TrimSpace(strings.TrimPrefix(text, "工作流执行失败"))
		detail = strings.TrimLeft(detail, "：: \t\r\n")
		detail = strings.TrimSpace(detail)
		if detail != "" {
			nested := HumanizeModelError(detail)
			if nested != "" && nested != detail {
				return nested
			}
			return "Dify 工作流执行失败：" + detail
		}
		return "Dify 工作流执行失败，请到 Dify 应用运行日志查看详情。"
	}
	return text
}

// IsQuotaExhaustedMessage 是否为余额不足/配额用尽类错误(充值才能解决,退避重试无效)。
func IsQuotaExhaustedMessage(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	return strings.Contains(lower, "insufficient_quota") ||
		strings.Contains(lower, "exceeded your current quota") ||
		strings.Contains(lower, "billing") ||
		strings.Contains(raw, "余额不足") ||
		strings.Contains(raw, "无可用资源包") ||
		strings.Contains(lower, `"code":"1113"`) ||
		strings.Contains(lower, "code: 1113") ||
		strings.Contains(raw, "模型供应商余额不足")
}

// IsTransientStreamError 是否为瞬态网络/流中断类错误(上游断流、连接重置、不完整读取)。
func IsTransientStreamError(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	return strings.Contains(lower, "chunkedencodingerror") ||
		strings.Contains(lower, "connection broken") ||
		strings.Contains(lower, "incompleteread") ||
		strings.Contains(lower, "connection reset") ||
		strings.Contains(lower, "connection aborted") ||
		strings.Contains(lower, "remotedisconnected") ||
		strings.Contains(lower, "connection broken: incompletedread")
}

// IsRateLimitMessage 是否为模型供应商限流类错误(429 / rate limit / RPM 超限)。
// 余额不足/配额用尽不是瞬时限流:GLM 以 429 返回 1113,重试无意义。
func IsRateLimitMessage(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	if IsQuotaExhaustedMessage(trimmed) {
		return false
	}
	lower := strings.ToLower(trimmed)
	return strings.Contains(lower, "rate limit") ||
		strings.Contains(lower, "too many requests") ||
		strings.Contains(lower, "429") ||
		strings.Contains(lower, "requests per minute") ||
		strings.Contains(lower, "requests per second") ||
		strings.Contains(lower, "model rate limit exceeded") ||
		strings.Contains(raw, "模型调用触发限流")
}

// IsWorkflowFailureMessage 判断是否为工作流/模型侧失败类可读消息
// (用于落库与前端展示,避免当成正常回答)。
func IsWorkflowFailureMessage(message string) bool {
	trimmed := strings.TrimSpace(message)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	// 历史错误文案检测:与 Java LlmErrorClassifier 对齐,文案本身属前端契约,保留不改。
	return strings.Contains(trimmed, "工作流执行失败") ||
		strings.Contains(trimmed, "没有可用的模型供应商") ||
		strings.Contains(trimmed, "模型供应商 API Key") ||
		strings.Contains(trimmed, "模型供应商额度不足") ||
		strings.Contains(trimmed, "模型供应商余额不足") ||
		strings.Contains(trimmed, "指定的模型不存在") ||
		strings.Contains(trimmed, "模型调用触发限流") ||
		strings.Contains(trimmed, "Dify 工作流执行失败") ||
		strings.Contains(lower, "has no provider supported") ||
		strings.Contains(lower, "plugininvokeerror")
}

// BuildReadableError 非 200 响应的可读错误(与 Java buildReadableError 逐字一致):
// 优先 humanize 命中;否则带 HTTP 状态与网关 code 前缀。
func BuildReadableError(responseCode int, errorBody string) string {
	message := ""
	code := ""
	var parsed map[string]any
	if err := json.Unmarshal([]byte(errorBody), &parsed); err == nil {
		code = strings.TrimSpace(jsonString(parsed, "code"))
		message = jsonString(parsed, "message")
		if strings.TrimSpace(message) == "" {
			message = jsonString(parsed, "error")
		}
	}
	if strings.TrimSpace(message) == "" {
		message = errorBody
	}
	message = strings.TrimSpace(message)
	if message == "" {
		message = "模型服务调用失败"
	}
	humanized := HumanizeModelError(message)
	if humanized != message {
		return humanized
	}
	if code != "" {
		return fmt.Sprintf("模型报错（HTTP %d, code=%s）: %s", responseCode, code, message)
	}
	return fmt.Sprintf("模型报错（HTTP %d）: %s", responseCode, message)
}
