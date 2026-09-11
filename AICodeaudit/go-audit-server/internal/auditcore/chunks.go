package auditcore

import (
	"strconv"
	"strings"
)

// 引导文案常量(与 Java AuditPromptDefaults 逐字一致,前端/模型有匹配依赖,禁止改写)。
const (
	EmptyRequestedMethodsGuidance = "【你声明需要更多信息，但 requested_methods 为空。" +
		"下一轮只回答：是否需要更多代码？" +
		"若需要，返回 need_more_information=true、status=processing、is_vulnerable=还不确定～，" +
		"并按「缺口枚举」列出 1–8 个完整方法签名（优先从「签名:」行原样复制），" +
		"在 information_request_reason 直说缺哪段代码、核对条件 A/B/C 哪一条；" +
		"不要猜测最终结论，不要填「需要人工复核」】"

	DuplicateRequestedMethodsGuidance = "【你请求的方法此前已提供过完整代码，本轮不再重复补发。" +
		"请基于会话中已有的代码重新核对条件 A/B/C 后给出结论；" +
		"如确需其他未提供的方法，返回 need_more_information=true、status=processing、" +
		"is_vulnerable=还不确定～，并在 requested_methods 中填入新的签名；" +
		"禁止重复请求已提供方法，禁止编造未提供的代码】"
)

// FormatCodeBlocks 输出各帧代码块(与 Java formatCodeBlocks 逐字一致)。
// omitBodyFrame 的方法体省略(其完整代码已作为 primaryCode 单独发送)。
func FormatCodeBlocks(frames []*CallChainFrame, omitBodyFrame *CallChainFrame) string {
	if len(frames) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, frame := range frames {
		sb.WriteString("### Frame ")
		sb.WriteString(strconv.Itoa(frame.Index + 1))
		sb.WriteString(" [")
		sb.WriteString(RoleLabel(frame.Role))
		sb.WriteString("] ")
		if frame.ClassName != "" {
			sb.WriteString(frame.ClassName)
		}
		if frame.MethodName != "" {
			sb.WriteString(".")
			sb.WriteString(frame.MethodName)
		}
		if loc := FormatLocation(frame); loc != "" {
			sb.WriteString(" — ")
			sb.WriteString(loc)
		}
		sb.WriteString("\n签名: ")
		sb.WriteString(frame.LogicalSignature)
		sb.WriteString("\n")
		switch {
		case isSameFrame(frame, omitBodyFrame):
			sb.WriteString("（完整代码见上方『审计代码』，此处从略）\n")
		case frame.FullCode && frame.MethodBlock != "":
			sb.WriteString(frame.MethodBlock)
			sb.WriteString("\n")
		case frame.CodeSource == CodeSourceMissing:
			sb.WriteString("（项目内未找到实现；method 请填完整签名: ")
			sb.WriteString(frame.LogicalSignature)
			sb.WriteString("）\n")
		default:
			sb.WriteString("（代码未嵌入本轮 prompt；需要时请 status=processing 且 method 填完整签名: ")
			sb.WriteString(frame.LogicalSignature)
			sb.WriteString("）\n")
		}
		sb.WriteString("\n")
	}
	return strings.TrimSpace(sb.String())
}

func isSameFrame(a, b *CallChainFrame) bool {
	if a == nil || b == nil {
		return false
	}
	return a == b || (a.LogicalSignature != "" && a.LogicalSignature == b.LogicalSignature)
}

// BuildSupplementCodeBlocks 单帧补码代码块(与 Java buildSupplementCodeBlocks 一致):
// 有方法体输出完整代码块,否则输出缺失提示。
func BuildSupplementCodeBlocks(frame *CallChainFrame) string {
	if frame == nil {
		return ""
	}
	if frame.MethodBlock == "" {
		return BuildMissingNotice(frame)
	}
	rendered := *frame
	rendered.FullCode = true
	return FormatCodeBlocks([]*CallChainFrame{&rendered}, nil)
}

// BuildMissingNotice 未命中实现时的提示行(与 Java buildMissingNotice 一致,含尾随换行)。
func BuildMissingNotice(frame *CallChainFrame) string {
	if frame == nil {
		return ""
	}
	return "【未在项目代码包中找到: " + frame.LogicalSignature + "】\n"
}

// 资源补码片段格式化(与 Java ProjectArchiveSession.format*SupplementChunk 逐字一致)。

// FormatXmlSupplementChunk XML 资源段落。
func FormatXmlSupplementChunk(entryPath, content string) string {
	path := entryPath
	if path == "" {
		path = "unknown.xml"
	}
	return "### 补充资源文件: " + path + "\n```xml\n" + content + "\n```"
}

// FormatGoSourceSupplementChunk Go 源文件/包段落。
func FormatGoSourceSupplementChunk(entryPath, content string) string {
	path := entryPath
	if path == "" {
		path = "unknown.go"
	}
	return "### 补充 Go 源码: " + path + "\n```go\n" + content + "\n```"
}

// FormatClassSourceSupplementChunk 类完整源码段落。
func FormatClassSourceSupplementChunk(classFqn, entryPath, content string) string {
	label := classFqn
	if label == "" {
		label = entryPath
	}
	if label == "" {
		label = "unknown"
	}
	return "### 补充类源码: " + label + "\n```java\n" + content + "\n```"
}

// FormatMethodBlockChunk 归档回退命中方法体时的段落(与 Java loadMethodBlockFromArchiveFallback 一致)。
func FormatMethodBlockChunk(label, fence, block string) string {
	return "### 补充方法实现: " + label + "\n```" + fence + "\n" + block + "\n```"
}

// FormatDeclarationOnlyChunk 只命中接口/抽象声明(无方法体)时的段落与引导。
func FormatDeclarationOnlyChunk(label, fence, declaration string) string {
	return FormatMethodBlockChunk(label, fence, declaration) +
		"\n【注意：上述为接口/抽象方法声明（无方法体）。请改点名其实现类方法" +
		"（如 XxxImpl.同名方法），勿重复请求该接口签名】"
}
