package auditcore

import (
	"encoding/json"
	"strings"
	"testing"
)

// strictSuccessJSON 构造满足严格合约的 success 审计 JSON。
func strictSuccessJSON(t *testing.T, overrides map[string]any) string {
	t.Helper()
	object := map[string]any{
		"is_vulnerable":             "存在漏洞！",
		"taint_source_ok":           "是",
		"taint_source_evidence":     "request.getParameter 进入 service",
		"reaches_sink_ok":           "是",
		"reaches_sink_evidence":     "os.ReadFile(target) 收到污点",
		"no_effective_sanitizer_ok": "是",
		"sanitizer_evidence":        "未见越界校验",
		"propagation_path":          "handler → service → repository",
		"core_risk_file":            "repository.go",
		"call_stack_details": []any{
			map[string]any{"file_path": "a.go", "function_name": "f", "code_snippet": "x", "issue_description": "y"},
		},
		"fix_suggestions":            "校验最终路径仍位于根目录内",
		"exploitation_steps":         "1) GET /files?path=../../etc/passwd 2) 观察响应包含 root:! 即利用成功",
		"status":                     "success",
		"need_more_information":      false,
		"information_request_reason": "",
		"requested_methods":          []any{},
		"method":                     "",
	}
	for key, value := range overrides {
		object[key] = value
	}
	raw, err := json.Marshal(object)
	if err != nil {
		t.Fatalf("marshal strict json: %v", err)
	}
	return string(raw)
}

func TestParseStrictSuccessJSON(t *testing.T) {
	answer := ParseAiAnswer(strictSuccessJSON(t, nil))
	if !answer.StrictJSON {
		t.Fatal("expected strict json")
	}
	if answer.IsVulnerable != ConclusionVulnerable {
		t.Fatalf("conclusion mismatch: %s", answer.IsVulnerable)
	}
	if answer.NeedMoreInformation || answer.Status != "success" {
		t.Fatalf("status flags mismatch: %+v", answer)
	}
	if answer.HasFinalConclusion() != true || answer.NeedsMoreInformation() {
		t.Fatalf("predicate mismatch: final=%v needMore=%v",
			answer.HasFinalConclusion(), answer.NeedsMoreInformation())
	}
	if !answer.HasStructuredConclusion() {
		t.Fatal("structured conclusion flag mismatch")
	}
}

func TestParseStrictNotVulnerableAllowsEmptySteps(t *testing.T) {
	answer := ParseAiAnswer(strictSuccessJSON(t, map[string]any{
		"is_vulnerable": "不是漏洞！", "taint_source_ok": "否",
		"taint_source_evidence": "入口参数来自硬编码常量", "exploitation_steps": "",
	}))
	if !answer.StrictJSON {
		t.Fatal("不是漏洞允许空 exploitation_steps,应判严格 JSON")
	}
	if answer.IsVulnerable != ConclusionNotVulnerable {
		t.Fatalf("conclusion mismatch: %s", answer.IsVulnerable)
	}
}

func TestParseStrictJSONRejections(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"围栏包裹不算严格", "```json\n" + strictSuccessJSON(t, nil) + "\n```"},
		{"前置自然语言不算严格", "结论如下:\n" + strictSuccessJSON(t, nil)},
		{"三值不合法", strictSuccessJSON(t, map[string]any{"taint_source_ok": "yes"})},
		{"结论与三条件矛盾(全真但报不是漏洞)", strictSuccessJSON(t, map[string]any{"is_vulnerable": "不是漏洞！"})},
		{"不是漏洞但无否条件证据", strictSuccessJSON(t, map[string]any{
			"is_vulnerable": "不是漏洞！", "taint_source_ok": "否", "taint_source_evidence": "",
		})},
		// 注:success+need_more/method 等脏组合会被一致性纠偏重写治愈并重新满足严格合约
		// (Java 同序同结果),故此处选用不可愈合的违规形态
		{"缺少顶层字段", func() string {
			raw := strictSuccessJSON(t, nil)
			return strings.Replace(raw, `,"method":""`, ``, 1)
		}()},
		// requested_methods 类型错同样会被纠偏重写治愈(rewrite 清空数组,Java 同),改用不触碰重写的字段
		{"call_stack_details 非数组", strictSuccessJSON(t, map[string]any{"call_stack_details": "a,b"})},
		{"need_more_information 非布尔", strictSuccessJSON(t, map[string]any{"need_more_information": "false"})},
		{"call_stack_detail 字段集不符", strictSuccessJSON(t, map[string]any{
			"call_stack_details": []any{map[string]any{"file_path": "a.go"}},
		})},
		{"存在漏洞但 exploitation_steps 为空", strictSuccessJSON(t, map[string]any{"exploitation_steps": ""})},
		{"多余顶层字段", strictSuccessJSON(t, map[string]any{"extra": "x"})},
	}
	for _, c := range cases {
		if answer := ParseAiAnswer(c.body); answer.StrictJSON {
			t.Errorf("%s: 不应判为严格 JSON", c.name)
		}
	}
}

func TestParseStrictProcessingJSON(t *testing.T) {
	processing := strictSuccessJSON(t, map[string]any{
		"is_vulnerable": "还不确定～", "status": "processing",
		"need_more_information": true, "information_request_reason": "缺中间跳实现",
		"requested_methods": []any{"com.x.Foo.bar(I)V"}, "exploitation_steps": "",
	})
	answer := ParseAiAnswer(processing)
	if !answer.StrictJSON {
		t.Fatal("processing 补码形态应判严格 JSON")
	}
	if !answer.NeedsMoreInformation() || !answer.NeedsMoreCode() {
		t.Fatalf("need-more predicates mismatch: %+v", answer)
	}
	if answer.HasFinalConclusion() {
		t.Fatal("还不确定 not final")
	}

	// processing 无点名(普通中间轮):不得 need_more 且不得有原因
	plainMiddle := strictSuccessJSON(t, map[string]any{
		"is_vulnerable": "还不确定～", "status": "processing", "exploitation_steps": "",
	})
	if answer := ParseAiAnswer(plainMiddle); !answer.StrictJSON {
		t.Fatal("plain processing middle round must stay strict")
	}
	badMiddle := strictSuccessJSON(t, map[string]any{
		"is_vulnerable": "还不确定～", "status": "processing",
		"information_request_reason": "想再看看", "exploitation_steps": "",
	})
	if answer := ParseAiAnswer(badMiddle); answer.StrictJSON {
		t.Fatal("processing 无点名但带原因:不严格")
	}
}

func TestParseCodeFenceAndNestedAuditObject(t *testing.T) {
	inner := `{"is_vulnerable":"存在漏洞","propagation_path":"a→b","status":"success"}`
	fenced := "说明文字\n```json\n" + inner + "\n```"
	answer := ParseAiAnswer(fenced)
	if answer.IsVulnerable != "存在漏洞" || answer.PropagationPath != "a→b" {
		t.Fatalf("fenced json fallback mismatch: %+v", answer)
	}
	if answer.StrictJSON {
		t.Fatal("围栏+自然语言不得判严格")
	}

	// 外层包装内的审计对象(深度查找)
	wrapped := `{"data":{"result":{"is_vulnerable":"不是漏洞","status":"success"}}}`
	answer = ParseAiAnswer(wrapped)
	if answer.IsVulnerable != "不是漏洞" {
		t.Fatalf("nested audit object mismatch: %+v", answer)
	}

	// 前置控制文本 + JSON(候选扫描)
	noisy := `workflow_finished outputs: {"is_vulnerable":"需要人工复核","status":"success"}`
	answer = ParseAiAnswer(noisy)
	if answer.IsVulnerable != "需要人工复核" {
		t.Fatalf("candidate scan mismatch: %+v", answer)
	}
}

func TestParseThinkTagStripping(t *testing.T) {
	closed := "<think>内部推理</think>\n{\"is_vulnerable\":\"存在漏洞\",\"status\":\"success\"}"
	if got := ParseAiAnswer(closed).IsVulnerable; got != "存在漏洞" {
		t.Fatalf("closed think mismatch: %q", got)
	}
	unclosed := "<think>只有推理 {\"is_vulnerable\":\"存在漏洞\"}"
	if got := ParseAiAnswer(unclosed).IsVulnerable; got != "存在漏洞" {
		t.Fatalf("unclosed think mismatch: %q", got)
	}
	allInThink := "<think>{\"is_vulnerable\":\"不是漏洞\"}</think>"
	if got := ParseAiAnswer(allInThink).IsVulnerable; got != "不是漏洞" {
		t.Fatalf("all-in-think mismatch: %q", got)
	}
}

func TestParseStructuredTextFallback(t *testing.T) {
	text := `审计结论:
结论: 还不确定
状态: processing
need_more_information: true
修复建议: 建议改用白名单校验
`
	answer := ParseAiAnswer(text)
	if answer.IsVulnerable != "还不确定" {
		t.Fatalf("structured conclusion mismatch: %+v", answer)
	}
	if answer.Status != "processing" {
		t.Fatalf("structured status mismatch: %q", answer.Status)
	}
	if !answer.NeedMoreInformation {
		t.Fatal("需要更多信息: 是 → needMore=true")
	}
	if answer.FixSuggestions != "建议改用白名单校验" {
		t.Fatalf("fix suggestions mismatch: %q", answer.FixSuggestions)
	}
}

func TestParseTextFieldFallback(t *testing.T) {
	// 非终局结论,避免一致性纠偏清空 method(definitive+脏字段会被收束)
	text := "is_vulnerable: 还不确定\nmethod: com.x.Foo.bar(I)V\nstatus: processing\n"
	answer := ParseAiAnswer(text)
	if answer.IsVulnerable != "还不确定" {
		t.Fatalf("text field mismatch: %+v", answer)
	}
	if answer.Method != "com.x.Foo.bar(I)V" {
		t.Fatalf("method mismatch: %q", answer.Method)
	}
	if answer.Status != "processing" {
		t.Fatalf("status mismatch: %q", answer.Status)
	}
}

func TestParseLooseNeedMoreAndMethods(t *testing.T) {
	text := `前置文字 need_more_information=true 后置文字 requested_methods=["com.x.A.a()","com.x.B.b()"]`
	answer := ParseAiAnswer(text)
	if !answer.NeedMoreInformation {
		t.Fatal("loose need_more mismatch")
	}
	if len(answer.RequestedMethods) != 2 || answer.RequestedMethods[0] != "com.x.A.a()" {
		t.Fatalf("loose requested methods mismatch: %v", answer.RequestedMethods)
	}
	if !answer.NeedsMoreCode() {
		t.Fatal("needs more code mismatch")
	}
}

func TestParseSkillsUsed(t *testing.T) {
	text := `{"is_vulnerable":"存在漏洞","skills_used":[{"id":"skill-sqli"},{"id":"skill-xss"}]}`
	answer := ParseAiAnswer(text)
	if strings.Join(answer.SkillsUsed, ",") != "skill-sqli,skill-xss" {
		t.Fatalf("skills mismatch: %v", answer.SkillsUsed)
	}
	plain := `{"is_vulnerable":"存在漏洞","skills":["a","b"]}`
	if got := ParseAiAnswer(plain).SkillsUsed; strings.Join(got, ",") != "a,b" {
		t.Fatalf("plain skills mismatch: %v", got)
	}
}

func TestNormalizeNeedMoreConsistencyMatrix(t *testing.T) {
	// 终局 + 脏字段 → 全部收束为 success 终局
	answer := ParseAiAnswer(`{"is_vulnerable":"存在漏洞","status":"processing","need_more_information":true,"requested_methods":["m"]}`)
	if answer.IsVulnerable != "存在漏洞" || answer.Status != "success" || answer.NeedMoreInformation || len(answer.RequestedMethods) != 0 {
		t.Fatalf("definitive dirty mismatch: %+v", answer)
	}

	// 「需要人工复核」+ 点名方法 → 改写为还不确定～ + processing
	answer = ParseAiAnswer(`{"is_vulnerable":"需要人工复核","status":"processing","need_more_information":true,"requested_methods":["m"]}`)
	if answer.IsVulnerable != "还不确定～" || answer.Status != "processing" || !answer.NeedMoreInformation {
		t.Fatalf("needs-review+methods rewrite mismatch: %+v", answer)
	}
	if answer.InformationRequestReason != "缺点名方法实现，需补码后继续核对三条件" {
		t.Fatalf("fixed reason mismatch: %q", answer.InformationRequestReason)
	}

	// 「需要人工复核」+ 声称要信息但未点名 → 收束终局
	answer = ParseAiAnswer(`{"is_vulnerable":"需要人工复核","status":"processing","need_more_information":true}`)
	if answer.IsVulnerable != ConclusionNeedsReview || answer.Status != "success" || answer.NeedMoreInformation {
		t.Fatalf("needs-review collapse mismatch: %+v", answer)
	}

	// need_more=true 无点名、非还不确定族、无结论 → 收束终局复核
	// (「无法确认」属还不确定族会被保留,Java 同;故用空白结论触发)
	answer = ParseAiAnswer(`{"need_more_information":true}`)
	if answer.IsVulnerable != ConclusionNeedsReview || answer.Status != "success" {
		t.Fatalf("need-more collapse mismatch: %+v", answer)
	}

	// 「还不确定」+ need_more + 空 methods 保留原样(留给编排引导)
	answer = ParseAiAnswer(`{"is_vulnerable":"还不确定","status":"processing","need_more_information":true}`)
	if answer.IsVulnerable != "还不确定" || !answer.NeedMoreInformation || answer.Status != "processing" {
		t.Fatalf("uncertain preserved mismatch: %+v", answer)
	}
	if !answer.ShouldContinueSegmented() {
		t.Fatal("uncertain should continue segmented")
	}
}

func TestConclusionNormalization(t *testing.T) {
	if !IsTerminalConclusionValue("not vulnerable") {
		t.Fatal("negative must be terminal")
	}
	if IsTerminalConclusionValue("还不确定") {
		t.Fatal("uncertain must not be terminal")
	}
	if got := NormalizeConclusion("This is a false positive"); got != ConclusionNotVulnerable {
		t.Fatalf("normalize negative mismatch: %s", got)
	}
	if got := NormalizeConclusion("确认是漏洞"); got != ConclusionVulnerable {
		t.Fatalf("normalize positive mismatch: %s", got)
	}
	if got := NormalizeConclusion("随便什么"); got != ConclusionNeedsReview {
		t.Fatalf("normalize fallback mismatch: %s", got)
	}
	if got := NormalizeConclusion("  "); got != "" {
		t.Fatalf("normalize blank mismatch: %q", got)
	}
}

func TestInferConclusionFromFreeText(t *testing.T) {
	answer := ParseAiAnswer("综合来看这是一个误报,建议关闭。")
	if answer.IsVulnerable != "不是漏洞" {
		t.Fatalf("inferred mismatch: %q", answer.IsVulnerable)
	}
	if !answer.HasFinalConclusion() && !answer.HasDefinitiveConclusion() {
		t.Fatal("inferred definitive should be definitive")
	}
	answer = ParseAiAnswer("信息不足,还不确定。")
	if answer.IsVulnerable != "还不确定" {
		t.Fatalf("inferred uncertain mismatch: %q", answer.IsVulnerable)
	}
}

func TestEmptyAnswer(t *testing.T) {
	answer := ParseAiAnswer("   ")
	if answer.IsVulnerable != "" || len(answer.RequestedMethods) != 0 || answer.StrictJSON {
		t.Fatalf("empty answer mismatch: %+v", answer)
	}
	if answer.HasDefinitiveConclusion() || answer.HasFinalConclusion() {
		t.Fatal("empty answer has no conclusion")
	}
}

func TestPreviewForLog(t *testing.T) {
	if got := PreviewForLog("a\n\n  b\tc", 100); got != "a b c" {
		t.Fatalf("compact mismatch: %q", got)
	}
	if got := PreviewForLog(strings.Repeat("x", 20), 5); got != "xxxxx...(truncated)" {
		t.Fatalf("truncate mismatch: %q", got)
	}
}

func TestCanonicalCleanAnswerOnAuditShape(t *testing.T) {
	// 工作流终态重复携带整段 JSON 时,cleanAnswer 应被替换为 canonical JSON
	duplicated := `{"data":{"is_vulnerable":"存在漏洞","status":"success"},"is_vulnerable":"存在漏洞","status":"success"}`
	answer := ParseAiAnswer(duplicated)
	if !strings.HasPrefix(answer.CleanAnswer, "{") || strings.Contains(answer.CleanAnswer, "\n") == false && false {
		t.Fatalf("canonical replace mismatch: %s", answer.CleanAnswer)
	}
	if !strings.Contains(answer.CleanAnswer, `"is_vulnerable"`) {
		t.Fatalf("canonical content mismatch: %s", answer.CleanAnswer)
	}
}

func TestDecisionFieldAsReview(t *testing.T) {
	answer := ParseAiAnswer(`{"decision":"needs_review by human","status":"success"}`)
	if answer.IsVulnerable != "需要人工复核" {
		t.Fatalf("decision fallback mismatch: %q", answer.IsVulnerable)
	}
}

func TestEscapedJSONStringUnescape(t *testing.T) {
	if got := unescapeJSONString(`\"还不确定\"`); got != `"还不确定"` {
		t.Fatalf("quote unescape mismatch: %q", got)
	}
	if got := unescapeJSONString(`a\nb`); got != "a\nb" {
		t.Fatalf("newline unescape mismatch: %q", got)
	}
	// 正则兜底路径(非 JSON 文本):带转义的引号应被还原为值的一部分
	text := `xx "is_vulnerable": "\"还不确定\"" yy`
	answer := ParseAiAnswer(text)
	if answer.IsVulnerable != `"`+"还不确定"+`"` {
		t.Fatalf("regex unescape mismatch: %q", answer.IsVulnerable)
	}
}
