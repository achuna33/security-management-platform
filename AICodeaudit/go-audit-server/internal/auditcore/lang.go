package auditcore

import "strings"

// 审计语言短码(与 Java AuditLanguageResolver 常量一致)。
const (
	LangGo   = "go"
	LangJava = "java"
	LangPHP  = "php"
	// Go worker 投影的调用图 schema 标记(go-call-graph/v1)。
	GoCallGraphSchemaMarker = "go-call-graph/"
	// PHP 引擎逻辑 ID 前缀(php:相对路径#符号#行号)。
	PHPSignaturePrefix = "php:"
)

// IsGoSignature Go worker 逻辑签名固定以 "go:" 开头。
func IsGoSignature(logicalSignature string) bool {
	return strings.HasPrefix(logicalSignature, "go:")
}

// IsPhpSignature PHP 引擎逻辑签名固定以 "php:" 开头。
func IsPhpSignature(logicalSignature string) bool {
	return strings.HasPrefix(logicalSignature, PHPSignaturePrefix)
}

// DetectLanguage 判定审计上下文语言。
// 优先级:帧签名前缀(go:/php:)→ callGraph schema 标记 → 项目语言归一。
// 与 Java AuditLanguageResolver.detect 对齐;normalize 简化为常用别名归一。
func DetectLanguage(chainFrames []*CallChainFrame, callGraphJSON, projectLanguage string) string {
	for _, frame := range chainFrames {
		if frame != nil && IsGoSignature(frame.LogicalSignature) {
			return LangGo
		}
	}
	for _, frame := range chainFrames {
		if frame != nil && IsPhpSignature(frame.LogicalSignature) {
			return LangPHP
		}
	}
	if strings.Contains(callGraphJSON, GoCallGraphSchemaMarker) {
		return LangGo
	}
	return NormalizeLanguage(projectLanguage)
}

// NormalizeLanguage 归一为短码;空或无法识别返回空串(Java 解析器兜底)。
func NormalizeLanguage(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	normalized := strings.ToLower(trimmed)
	switch normalized {
	case "golang":
		return LangGo
	case "go":
		return LangGo
	case "php":
		return LangPHP
	case "java", "jsp", "javase":
		return LangJava
	default:
		return normalized
	}
}
