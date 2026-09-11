package stream

import (
	"regexp"
	"strings"
)

// 工作流控制类 SSE 事件:无用户可见文本,不得进入 answer 累积。
var workflowControlEvents = map[string]bool{
	"workflow_started":         true,
	"workflow_finished":        true,
	"node_started":             true,
	"node_finished":            true,
	"iteration_started":        true,
	"iteration_completed":      true,
	"parallel_branch_started":  true,
	"parallel_branch_finished": true,
	"message_end":              true,
	"message_replace":          true,
	"ping":                     true,
}

// IsWorkflowControlEvent 是否为工作流控制事件(小写归一后判定)。
func IsWorkflowControlEvent(eventType string) bool {
	normalized := strings.ToLower(strings.TrimSpace(eventType))
	return normalized != "" && workflowControlEvents[normalized]
}

func normalizeEventType(eventType string) string {
	return strings.ToLower(strings.TrimSpace(eventType))
}

// unresolvedSelectorResidue Dify 回复模板引用未执行分支变量时,流式 answer 出现
// 「节点ID.变量名」占位符残片(如 1788001000007.json_text1776752651592.text),
// 必须整段丢弃,否则拼接进正文落库污染 aiAuditResult。
var unresolvedSelectorResidue = regexp.MustCompile(`^(?:\d{9,16}\.[A-Za-z_][A-Za-z0-9_]*)+$`)

// IsUnresolvedSelectorResidue 整段内容均为未解析变量占位符残片时返回 true。
func IsUnresolvedSelectorResidue(text string) bool {
	trimmed := strings.TrimSpace(text)
	return trimmed != "" && unresolvedSelectorResidue.MatchString(trimmed)
}

// ExtractStreamAnswerText 提取用户可见的 answer 增量;过滤工作流控制事件名
// 误写入 answer、以及未解析变量占位符残片(与 Java extractStreamAnswerText 同序)。
func ExtractStreamAnswerText(jsonRoot map[string]any, eventType string) string {
	if jsonRoot == nil {
		return ""
	}
	normalized := normalizeEventType(eventType)
	switch normalized {
	case "text_chunk":
		text := nestedString(jsonRoot, "data", "text")
		if text == "" || IsUnresolvedSelectorResidue(text) {
			return ""
		}
		return text
	case "workflow_finished":
		outputs := extractWorkflowOutputsText(jsonRoot)
		if outputs == "" || IsUnresolvedSelectorResidue(outputs) {
			return ""
		}
		return outputs
	}
	if IsWorkflowControlEvent(normalized) {
		return ""
	}
	answer := firstNonBlank(
		jsonString(jsonRoot, "answer"),
		nestedString(jsonRoot, "data", "answer"),
		nestedString(jsonRoot, "data", "text"),
		nestedString(jsonRoot, "data", "outputs", "text"),
		nestedString(jsonRoot, "data", "outputs", "answer"),
		nestedString(jsonRoot, "data", "output", "text"),
	)
	if answer == "" {
		return ""
	}
	if IsWorkflowControlEvent(answer) {
		return ""
	}
	if IsUnresolvedSelectorResidue(answer) {
		return ""
	}
	return answer
}

// extractWorkflowOutputsText 从 workflow_finished / node_finished 等事件的
// data.outputs 提取用户可见文本(候选次序与 Java 一致)。
func extractWorkflowOutputsText(jsonRoot map[string]any) string {
	data, _ := jsonRoot["data"].(map[string]any)
	if data == nil {
		return ""
	}
	fromOutputs := firstNonBlank(
		nestedString(data, "outputs", "text"),
		nestedString(data, "outputs", "answer"),
		nestedString(data, "outputs", "result"),
		nestedString(data, "outputs", "message"),
		nestedString(data, "output", "text"),
		nestedString(data, "output", "answer"),
	)
	return fromOutputs
}

// ExtractStreamThinkingText 提取思考增量(agent_thought 优先)。
func ExtractStreamThinkingText(jsonRoot map[string]any, eventType string) string {
	if jsonRoot == nil || IsWorkflowControlEvent(eventType) {
		return ""
	}
	normalized := normalizeEventType(eventType)
	if normalized == "agent_thought" {
		if thought := jsonString(jsonRoot, "thought"); strings.TrimSpace(thought) != "" {
			return thought
		}
	}
	thinking := firstNonBlank(
		jsonString(jsonRoot, "thinking"),
		nestedString(jsonRoot, "data", "thought"),
		nestedString(jsonRoot, "data", "thinking"),
	)
	return thinking
}

// ExtractWorkflowProgressText 将工作流节点进度转为可流式展示的状态行(非 LLM 正文)。
// 标题取 data.title → node_type → node_id → "节点"。
func ExtractWorkflowProgressText(jsonRoot map[string]any, eventType string) string {
	if jsonRoot == nil {
		return ""
	}
	normalized := normalizeEventType(eventType)
	if normalized == "workflow_started" {
		return "▸ 工作流已开始\n"
	}
	if normalized != "node_started" && normalized != "node_finished" {
		return ""
	}
	data, _ := jsonRoot["data"].(map[string]any)
	if data == nil {
		return ""
	}
	title := firstNonBlank(jsonString(data, "title"), jsonString(data, "node_type"), jsonString(data, "node_id"))
	if strings.TrimSpace(title) == "" {
		title = "节点"
	}
	if normalized == "node_started" {
		return "▸ " + title + " …\n"
	}
	return "✓ " + title + "\n"
}

// ExtractReadableMessage 提取事件中的可读错误/状态消息(未经 humanize)。
// 候选次序与 Java extractReadableMessage 逐条一致。
func ExtractReadableMessage(jsonRoot map[string]any) string {
	if jsonRoot == nil {
		return ""
	}
	eventName := normalizeEventType(jsonString(jsonRoot, "event"))
	if eventName == "workflow_finished" || eventName == "node_finished" || eventName == "error" {
		return extractTerminalEventMessage(jsonRoot, eventName)
	}
	if IsWorkflowControlEvent(eventName) {
		return ""
	}
	direct := firstNonBlank(
		jsonString(jsonRoot, "message"),
		jsonString(jsonRoot, "error"),
		jsonString(jsonRoot, "status_message"),
		jsonString(jsonRoot, "msg"),
	)
	if direct != "" {
		if IsWorkflowControlEvent(direct) {
			return ""
		}
		return direct
	}

	if workflowRun, ok := jsonRoot["workflow_run"].(map[string]any); ok {
		status := jsonString(workflowRun, "status")
		errText := firstNonBlank(
			jsonString(workflowRun, "error"),
			jsonString(workflowRun, "message"),
			jsonString(workflowRun, "detail"),
			nestedString(workflowRun, "outputs", "text"),
			nestedString(workflowRun, "outputs", "message"),
		)
		if strings.EqualFold(status, "failed") {
			if errText == "" {
				return "工作流执行失败"
			}
			return "工作流执行失败：" + errText
		}
		if errText != "" {
			return errText
		}
	}

	if data, ok := jsonRoot["data"].(map[string]any); ok {
		msg := firstNonBlank(
			jsonString(data, "message"),
			jsonString(data, "error"),
			jsonString(data, "text"),
			jsonString(data, "answer"),
			nestedString(data, "error", "message"),
			nestedString(data, "error", "args", "description"),
			nestedString(data, "outputs", "text"),
			nestedString(data, "outputs", "message"),
			nestedString(data, "outputs", "answer"),
			nestedString(data, "output", "text"),
			nestedString(data, "output", "message"),
		)
		if msg != "" {
			return msg
		}
	}

	// 某些节点在事件体顶层给出 args.description / details.message
	nestedTop := firstNonBlank(
		nestedString(jsonRoot, "args", "description"),
		nestedString(jsonRoot, "details", "message"),
		nestedString(jsonRoot, "error", "message"),
	)
	if nestedTop != "" {
		return nestedTop
	}

	// 最后兜底:递归扫描常见错误键,捕获 PluginInvokeError 等深层结构
	return deepFindReadableMessage(jsonRoot)
}

// extractTerminalEventMessage workflow_finished / node_finished / error 的终态消息。
func extractTerminalEventMessage(jsonRoot map[string]any, eventName string) string {
	if data, ok := jsonRoot["data"].(map[string]any); ok {
		status := jsonString(data, "status")
		errText := firstNonBlank(
			jsonString(data, "error"),
			jsonString(data, "message"),
			nestedString(data, "error", "message"),
			nestedString(data, "error", "args", "description"),
		)
		if strings.EqualFold(status, "failed") {
			if errText == "" {
				return "工作流执行失败"
			}
			return "工作流执行失败：" + errText
		}
		if eventName == "error" && errText != "" {
			return errText
		}
		if outputs := extractWorkflowOutputsText(jsonRoot); outputs != "" {
			return outputs
		}
		if errText != "" {
			return errText
		}
	}
	return firstNonBlank(jsonString(jsonRoot, "message"), jsonString(jsonRoot, "error"))
}

// deepFindReadableMessage 递归扫描 message/error/description/detail/status_message/msg;
// 内嵌 JSON 字符串继续提取内部 message(PluginInvokeError 形态)。
func deepFindReadableMessage(node any) string {
	switch value := node.(type) {
	case map[string]any:
		direct := firstNonBlank(
			jsonString(value, "message"),
			jsonString(value, "error"),
			jsonString(value, "description"),
			jsonString(value, "detail"),
			jsonString(value, "status_message"),
			jsonString(value, "msg"),
		)
		if direct != "" {
			return normalizePossibleJSONString(direct)
		}
		for _, key := range sortedKeys(value) {
			if found := deepFindReadableMessage(value[key]); found != "" {
				return found
			}
		}
		return ""
	case []any:
		for _, item := range value {
			if found := deepFindReadableMessage(item); found != "" {
				return found
			}
		}
		return ""
	case string:
		return normalizePossibleJSONString(value)
	default:
		return ""
	}
}

// normalizePossibleJSONString 内嵌 JSON 字符串(如 PluginInvokeError 的 error text)
// 继续提取内部 message。
func normalizePossibleJSONString(raw string) string {
	text := strings.TrimSpace(raw)
	if text == "" {
		return ""
	}
	if (strings.HasPrefix(text, "{") && strings.HasSuffix(text, "}")) ||
		(strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]")) {
		var obj map[string]any
		if err := jsonUnmarshal([]byte(text), &obj); err == nil {
			nested := firstNonBlank(
				jsonString(obj, "message"),
				jsonString(obj, "error"),
				nestedString(obj, "error", "message"),
				nestedString(obj, "args", "description"),
			)
			if nested != "" {
				return nested
			}
		}
	}
	return text
}

func nestedString(root map[string]any, path ...string) string {
	current := root
	for i, key := range path {
		if current == nil {
			return ""
		}
		value, exists := current[key]
		if !exists || value == nil {
			return ""
		}
		if i == len(path)-1 {
			return stringifyValue(value)
		}
		next, ok := value.(map[string]any)
		if !ok {
			return ""
		}
		current = next
	}
	return ""
}

func firstNonBlank(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
