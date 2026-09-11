package stream

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestHumanizeModelErrorVectors(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "no-provider 带模型 ID",
			raw:  `Model id : glm-4.5-air , has no provider supported`,
			want: "当前选用的模型「glm-4.5-air」在 Dify 中没有可用的模型供应商。" +
				"请到「模型配置」更换已接入的模型，或在 Dify 控制台为该模型启用对应供应商并核对 API Key。",
		},
		{
			name: "no-provider 泛化",
			raw:  `some model has no provider supported here`,
			want: "当前选用的模型在 Dify 中没有可用的模型供应商。" +
				"请到「模型配置」更换已接入的模型，或在 Dify 控制台检查供应商与 API Key。",
		},
		{
			name: "invalid api key",
			raw:  `incorrect api key provided`,
			want: "模型供应商 API Key 无效或未配置，请在 Dify 控制台检查对应供应商凭证。",
		},
		{
			name: "GLM 1113 余额不足",
			raw:  `{"code":"1113","message":"余额不足"}`,
			want: "模型供应商余额不足或无可用资源包（GLM 错误码 1113），请充值或更换模型后重试。",
		},
		{
			name: "insufficient quota",
			raw:  `You exceeded your current quota`,
			want: "模型供应商余额不足或无可用资源包（GLM 错误码 1113），请充值或更换模型后重试。",
		},
		{
			name: "model not found",
			raw:  `the model ` + "`x`" + ` does not exist`,
			want: "指定的模型不存在或未开通，请在「模型配置」中更换可用模型。",
		},
		{
			name: "rate limit",
			raw:  `Rate limit exceeded, 429 too many requests`,
			want: "模型调用触发限流，请稍后重试或降低并发。",
		},
		{
			name: "工作流失败内层可人性化",
			raw:  `工作流执行失败：Model id : foo, has no provider supported`,
			want: "当前选用的模型「foo」在 Dify 中没有可用的模型供应商。" +
				"请到「模型配置」更换已接入的模型，或在 Dify 控制台为该模型启用对应供应商并核对 API Key。",
		},
		{
			name: "工作流失败带明细",
			raw:  `工作流执行失败：节点超时`,
			want: "Dify 工作流执行失败：节点超时",
		},
		{
			name: "工作流失败无明细",
			raw:  `工作流执行失败`,
			want: "Dify 工作流执行失败，请到 Dify 应用运行日志查看详情。",
		},
		{
			name: "未知原文透传",
			raw:  "某个未知错误",
			want: "某个未知错误",
		},
	}
	for _, c := range cases {
		if got := HumanizeModelError(c.raw); got != c.want {
			t.Errorf("%s:\n got: %s\nwant: %s", c.name, got, c.want)
		}
	}
	if got := HumanizeModelError(""); got != "" {
		t.Fatalf("empty must stay empty: %q", got)
	}
}

func TestQuotaIsNotRateLimit(t *testing.T) {
	quota := `{"code":"1113","message":"无可用资源包"}`
	if !IsQuotaExhaustedMessage(quota) {
		t.Fatal("expected quota exhausted")
	}
	if IsRateLimitMessage(quota) {
		t.Fatal("quota exhausted must NOT classify as rate limit (429+1113 不可重试)")
	}
	if !IsRateLimitMessage("429 Too Many Requests") {
		t.Fatal("plain 429 must classify as rate limit")
	}
}

func TestTransientStreamError(t *testing.T) {
	for _, raw := range []string{"ChunkedEncodingError", "connection reset by peer", "RemoteDisconnected"} {
		if !IsTransientStreamError(raw) {
			t.Errorf("expected transient: %s", raw)
		}
	}
	if IsTransientStreamError("invalid_api_key") {
		t.Error("must not classify as transient")
	}
}

func TestWorkflowFailureMessage(t *testing.T) {
	for _, message := range []string{
		"工作流执行失败：x",
		"Dify 工作流执行失败，请到 Dify 应用运行日志查看详情。",
		"模型供应商 API Key 无效或未配置，请在 Dify 控制台检查对应供应商凭证。",
		"PluginInvokeError: boom",
	} {
		if !IsWorkflowFailureMessage(message) {
			t.Errorf("expected workflow failure: %s", message)
		}
	}
	if IsWorkflowFailureMessage("这是正常回答") {
		t.Error("normal answer must not be workflow failure")
	}
}

func TestBuildReadableError(t *testing.T) {
	if got := BuildReadableError(400, `{"code":"invalid_param","message":"bad input"}`); got !=
		"模型报错（HTTP 400, code=invalid_param）: bad input" {
		t.Fatalf("code form mismatch: %s", got)
	}
	if got := BuildReadableError(500, `plain text error`); got !=
		"模型报错（HTTP 500）: plain text error" {
		t.Fatalf("plain form mismatch: %s", got)
	}
	if got := BuildReadableError(401, `{"message":"incorrect api key"}`); got !=
		"模型供应商 API Key 无效或未配置，请在 Dify 控制台检查对应供应商凭证。" {
		t.Fatalf("humanize precedence mismatch: %s", got)
	}
	if got := BuildReadableError(502, ``); got != "模型报错（HTTP 502）: 模型服务调用失败" {
		t.Fatalf("empty body mismatch: %s", got)
	}
}

func TestExtractStreamAnswerText(t *testing.T) {
	mustJSON := func(raw string) map[string]any {
		var out map[string]any
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatalf("bad fixture: %v", err)
		}
		return out
	}
	cases := []struct {
		name      string
		eventType string
		raw       string
		want      string
	}{
		{"text_chunk 常规", "text_chunk", `{"data":{"text":"hello"}}`, "hello"},
		{"text_chunk 残片", "text_chunk", `{"data":{"text":"1788001000007.var_name"}}`, ""},
		{"workflow_finished outputs.text", "workflow_finished", `{"data":{"outputs":{"text":"结论"}}}`, "结论"},
		{"workflow_finished outputs.result", "workflow_finished", `{"data":{"outputs":{"result":"R"}}}`, "R"},
		{"控制事件", "node_started", `{"answer":"x"}`, ""},
		{"顶层 answer", "message", `{"answer":"A"}`, "A"},
		{"data.answer 兜底", "message", `{"data":{"answer":"B"}}`, "B"},
		{"outputs 兜底次序", "message", `{"data":{"text":"T","outputs":{"text":"O"}}}`, "T"},
		{"answer 是控制事件名", "message", `{"answer":"message_end"}`, ""},
		{"message_replace 被排除", "message", `{"answer":"message_replace"}`, ""},
	}
	for _, c := range cases {
		if got := ExtractStreamAnswerText(mustJSON(c.raw), c.eventType); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestExtractWorkflowProgressText(t *testing.T) {
	mustJSON := func(raw string) map[string]any {
		var out map[string]any
		_ = json.Unmarshal([]byte(raw), &out)
		return out
	}
	if got := ExtractWorkflowProgressText(mustJSON(`{}`), "workflow_started"); got != "▸ 工作流已开始\n" {
		t.Fatalf("workflow_started mismatch: %q", got)
	}
	if got := ExtractWorkflowProgressText(mustJSON(`{"data":{"title":"审计"}}`), "node_started"); got != "▸ 审计 …\n" {
		t.Fatalf("node_started title mismatch: %q", got)
	}
	if got := ExtractWorkflowProgressText(mustJSON(`{"data":{"node_type":"llm"}}`), "node_finished"); got != "✓ llm\n" {
		t.Fatalf("node_type fallback mismatch: %q", got)
	}
	if got := ExtractWorkflowProgressText(mustJSON(`{"data":{}}`), "node_finished"); got != "✓ 节点\n" {
		t.Fatalf("default title mismatch: %q", got)
	}
	if got := ExtractWorkflowProgressText(mustJSON(`{}`), "message"); got != "" {
		t.Fatalf("non-progress event mismatch: %q", got)
	}
}

func TestExtractReadableMessageDeepScan(t *testing.T) {
	// data.error 为对象时:与 Java fastjson2 getString 同语义,
	// 序列化为 JSON 文本直接返回(data 分支不做 normalize 透传)
	raw := `{"data":{"error":{"args":{"description":"[{\"message\":\"插件调用失败: LLM 超时\"}]"}}}}`
	var root map[string]any
	_ = json.Unmarshal([]byte(raw), &root)
	if got := ExtractReadableMessage(root); !strings.Contains(got, "插件调用失败") {
		t.Fatalf("data-branch object error mismatch: %q", got)
	}

	// 深层兜底扫描:无常规键时递归命中内层 message
	deep := `{"whatever":{"inner":{"message":"深层消息"}}}`
	var deepRoot map[string]any
	_ = json.Unmarshal([]byte(deep), &deepRoot)
	if got := ExtractReadableMessage(deepRoot); got != "深层消息" {
		t.Fatalf("deep scan mismatch: %q", got)
	}

	// workflow_finished + status failed → 终态文案
	failed := `{"event":"workflow_finished","data":{"status":"failed","error":"boom"}}`
	var failedRoot map[string]any
	_ = json.Unmarshal([]byte(failed), &failedRoot)
	if got := ExtractReadableMessage(failedRoot); got != "工作流执行失败：boom" {
		t.Fatalf("failed status mismatch: %q", got)
	}
}

func TestIsUnresolvedSelectorResidue(t *testing.T) {
	if !IsUnresolvedSelectorResidue("1788001000007.json_text1776752651592.text") {
		t.Fatal("expected residue")
	}
	if !IsUnresolvedSelectorResidue("1788001000007.node1") {
		t.Fatal("expected single-fragment residue")
	}
	if IsUnresolvedSelectorResidue("正常文本 1788001000007.x") {
		t.Fatal("mixed content is not residue")
	}
	if IsUnresolvedSelectorResidue("  ") {
		t.Fatal("blank is not residue")
	}
}
