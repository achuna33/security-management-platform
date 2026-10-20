// Package auditcore 承载自建 Agent 审计流程的纯逻辑组件:
// 调用链帧、hint 解析(语言 SPI)、补码片段格式化与归档取码。
// 对应 Java 侧 audit/ai 包(CallChainFrame / MethodHintResolvers / CallChainCodeExtractor)。
package auditcore

// CodeSource 帧代码来源。
type CodeSource string

const (
	CodeSourceProject CodeSource = "PROJECT"
	CodeSourceMissing CodeSource = "MISSING"
)

// FrameRole 帧角色。
type FrameRole string

const (
	RoleSource       FrameRole = "SOURCE"
	RoleIntermediate FrameRole = "INTERMEDIATE"
	RoleSink         FrameRole = "SINK"
)

// CallChainFrame 调用链上一帧的方法与代码(可为签名占位,无 MethodBlock)。
// 字段语义与 Java CallChainFrame 一一对应。
type CallChainFrame struct {
	// 链上逻辑 ID,如 com.foo.Bar.baz(I)V 或 go:pkg#Recv.M func(...)
	LogicalSignature    string
	NormalizedSignature string
	ClassName           string
	MethodName          string
	File                string
	Line                string
	Role                FrameRole
	CodeSource          CodeSource
	// FullCode 表示当前 prompt 中包含完整 MethodBlock。
	FullCode    bool
	MethodBlock string
	Index       int
}

// RoleLabel 输出中文角色标签(与 Java roleLabel 逐字一致)。
func RoleLabel(role FrameRole) string {
	switch role {
	case RoleSource:
		return "入口"
	case RoleSink:
		return "Sink"
	default:
		return "传播"
	}
}

// FormatLocation 输出 file:line 定位(与 Java formatLocation 一致)。
func FormatLocation(frame *CallChainFrame) string {
	if frame.File != "" {
		if frame.Line != "" {
			return frame.File + ":" + frame.Line
		}
		return frame.File
	}
	return ""
}
