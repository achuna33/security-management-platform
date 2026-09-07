package analyzer

import (
	"context"
	"strings"
	"testing"

	"com.codeaudit/go-analysis-worker/internal/model"
)

// 本文件对应《Go代码审计污点分析与SAST缺陷清单》§8 建议回归测试集：
// 每个 fixture 同时验证 finding 数量、finding key 稳定性、evidence 步骤
// （source/propagation/return/field/sink）、chains 的 pathKey/verdict/截断标记。

func analyzeInline(t *testing.T, files map[string]string, options map[string]any) *model.AnalysisResult {
	t.Helper()
	entries := make([]any, 0, len(files))
	for name, content := range files {
		entries = append(entries, map[string]any{"path": name, "content": content})
	}
	if options == nil {
		options = map[string]any{}
	}
	options["inlineTextArtifacts"] = entries
	result, err := New().Analyze(context.Background(), model.AnalysisRequest{
		AnalysisRunID: "fixture-run", Engine: "GO_DEEP", Language: "go",
		AnalyzerOptions: options,
	})
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	return result
}

func findingsOf(result *model.AnalysisResult, ruleCode string) []model.UnifiedFinding {
	matched := make([]model.UnifiedFinding, 0)
	for _, finding := range result.Findings {
		if finding.RuleCode == ruleCode {
			matched = append(matched, finding)
		}
	}
	return matched
}

func hasEvidenceKind(finding model.UnifiedFinding, kind string) bool {
	for _, step := range finding.Evidence {
		if step.Kind == kind {
			return true
		}
	}
	return false
}

// fixture: taint-return-value.go —— source 封装在函数返回值中（GO-004）。
func TestFixtureReturnValuePropagation(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"os"
)

func readUserInput() string {
	return os.Getenv("USER_INPUT")
}

func query(db *sql.DB) {
	value := readUserInput()
	_, _ = db.Query(value)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 {
		t.Fatalf("expected one finding, got %#v", result.Findings)
	}
	finding := findings[0]
	if finding.ProofStatus != "PROVEN" {
		t.Fatalf("return-value propagation should reach sink: %#v", finding)
	}
	if !hasEvidenceKind(finding, "PROPAGATION_RETURN") {
		t.Fatalf("expected PROPAGATION_RETURN evidence: %#v", finding.Evidence)
	}
}

// fixture: taint-struct-field.go —— 字段敏感：只污染对应字段（GO-005）。
func TestFixtureStructFieldSensitivity(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

type Request struct {
	UserID string
	Token  string
}

func handle(r *http.Request, db *sql.DB) {
	req := Request{}
	req.UserID = r.URL.Query().Get("id")
	safe := req.Token
	_, _ = db.Query("select ... where token = " + safe)
}

func vulnerable(r *http.Request, db *sql.DB) {
	req := Request{}
	req.UserID = r.URL.Query().Get("id")
	_, _ = db.Query("select ... where id = " + req.UserID)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings (vulnerable + true negative), got %#v", result.Findings)
	}
	byMethod := map[string]model.UnifiedFinding{}
	for _, finding := range findings {
		byMethod[finding.MethodName] = finding
	}
	if byMethod["vulnerable"].ProofStatus != "PROVEN" {
		t.Fatalf("tainted field should reach sink: %#v", byMethod["vulnerable"])
	}
	if byMethod["handle"].ProofStatus != "NOT_REACHABLE" {
		t.Fatalf("untainted sibling field must not be over-tainted: %#v", byMethod["handle"])
	}
}

// fixture: taint-map-index.go —— Map 键敏感 + 未知索引弱命中（GO-005）。
func TestFixtureMapIndexSensitivity(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handle(r *http.Request, db *sql.DB, k string) {
	values := map[string]string{}
	values["sql"] = r.URL.Query().Get("q")
	_, _ = db.Query(values["sql"])
	_, _ = db.Query(values["other"])
	_, _ = db.Query(values[k])
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings (PROVEN + NOT_REACHABLE + weak CANDIDATE), got %#v", findings)
	}
	byVerdict := map[string]int{}
	for _, finding := range findings {
		byVerdict[finding.ProofStatus]++
	}
	if byVerdict["PROVEN"] != 1 || byVerdict["NOT_REACHABLE"] != 1 || byVerdict["CANDIDATE"] != 1 {
		t.Fatalf("unexpected verdict distribution: %#v", byVerdict)
	}
	for _, finding := range findings {
		if finding.ProofStatus == "CANDIDATE" && finding.DegradationReason != "CONTAINER_UNKNOWN_INDEX" {
			t.Fatalf("weak container read must record CONTAINER_UNKNOWN_INDEX: %#v", finding)
		}
	}
}

// fixture: taint-slice-index.go —— Slice 元素敏感（GO-005）。
func TestFixtureSliceIndexSensitivity(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handle(r *http.Request, db *sql.DB) {
	arr := make([]string, 2)
	arr[0] = r.URL.Query().Get("q")
	_, _ = db.Query(arr[0])
	_, _ = db.Query(arr[1])
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %#v", findings)
	}
	byVerdict := map[string]model.UnifiedFinding{}
	for _, finding := range findings {
		byVerdict[finding.ProofStatus] = finding
	}
	if byVerdict["PROVEN"].Line == byVerdict["NOT_REACHABLE"].Line {
		t.Fatalf("findings must be independently localized: %#v", findings)
	}
}

// fixture: taint-branch-join.go —— 分支合流：安全分支赋值不覆盖危险状态，
// 危险分支赋值以 may-taint 呈现（GO-006）。
func TestFixtureBranchJoin(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func sanitizeOverwrite(r *http.Request, db *sql.DB, trusted bool) {
	value := r.URL.Query().Get("q")
	if trusted {
		value = "constant"
	}
	_, _ = db.Query(value)
}

func conditionalTaint(r *http.Request, db *sql.DB, cond bool) {
	value := "constant"
	if cond {
		value = r.URL.Query().Get("q")
	}
	_, _ = db.Query(value)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %#v", findings)
	}
	for _, finding := range findings {
		if finding.ProofStatus != "CANDIDATE" {
			t.Fatalf("branch-joined taint must stay possible (CANDIDATE), not lost nor PROVEN: %#v", finding)
		}
		if !strings.Contains(finding.DegradationReason, "BRANCH_JOIN") {
			t.Fatalf("joined origin must record BRANCH_JOIN: %#v", finding)
		}
	}
}

// fixture: taint-variable-shadow.go —— 内层块同名变量遮蔽不泄漏（GO-006）。
func TestFixtureVariableShadowing(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handle(r *http.Request, db *sql.DB, cond bool) {
	value := r.URL.Query().Get("q")
	if cond {
		value := "constant"
		_, _ = db.Query(value)
	}
	_, _ = db.Query(value)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	// 内层 shadow 后的 sink 不应报 PROVEN；外层 value 的污点必须保留。
	if len(findings) != 1 {
		t.Fatalf("expected exactly the outer sink finding, got %#v", findings)
	}
	if findings[0].ProofStatus == "NOT_REACHABLE" {
		t.Fatalf("outer taint must survive inner shadowing: %#v", findings[0])
	}
}

// fixture: taint-multiple-sources.go —— 同一 callee 参数多来源并存（GO-007）。
func TestFixtureMultipleSourcesSameParam(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
	"os"
)

func query(v string, db *sql.DB) {
	_, _ = db.Query(v)
}

func handler(r *http.Request, db *sql.DB, useEnv bool) {
	if useEnv {
		query(os.Getenv("Q"), db)
	} else {
		query(r.FormValue("q"), db)
	}
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 {
		t.Fatalf("expected one aggregated finding, got %#v", findings)
	}
	if len(findings[0].Chains) != 2 {
		t.Fatalf("both sources must coexist as chains: %#v", findings[0].Chains)
	}
	pathKeys := map[string]bool{}
	for _, chain := range findings[0].Chains {
		key, _ := chain["pathKey"].(string)
		if key == "" || pathKeys[key] {
			t.Fatalf("chains must have distinct non-empty pathKeys: %#v", findings[0].Chains)
		}
		pathKeys[key] = true
	}
}

// fixture: taint-interface-dispatch.go —— 接口调用建立候选边（GO-002）。
func TestFixtureInterfaceDispatch(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

type Handler interface {
	Handle(v string)
}

type Service struct{}

func (Service) Handle(v string, db *sql.DB) {
	_, _ = db.Query(v)
}

func run(h Handler, value string, db *sql.DB) {
	h.Handle(value)
}

func handler(r *http.Request, h Handler, db *sql.DB) {
	run(h, r.FormValue("q"), db)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("interface dispatch candidate edge should carry taint to implementation: %#v", findings)
	}
	sawInterfaceEdge := false
	edges := result.CallGraph["edges"].([]model.GraphEdge)
	for _, edge := range edges {
		if edge.DispatchType == "interface" && strings.Contains(edge.CalleeID, "Service.Handle") {
			sawInterfaceEdge = true
		}
	}
	if !sawInterfaceEdge {
		t.Fatalf("expected interface dispatch edge to Service.Handle: %#v", edges)
	}
}

// fixture: taint-function-value.go —— 函数值/闭包调用保留调用关系（GO-002）。
func TestFixtureFunctionValueAndClosure(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func query(v string, db *sql.DB) {
	_, _ = db.Query(v)
}

func handler(r *http.Request, db *sql.DB) {
	input := r.FormValue("q")
	fn := func(v string, db *sql.DB) {
		_, _ = db.Query(v)
	}
	fn(input, db)
	g := query
	g(input, db)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 2 {
		t.Fatalf("closure body and target function must both be analyzed: %#v", findings)
	}
	sawFunctionValueEdge := false
	sawClosureNode := false
	for _, edge := range result.CallGraph["edges"].([]model.GraphEdge) {
		if edge.DispatchType == "function_value" {
			sawFunctionValueEdge = true
		}
	}
	for _, node := range result.CallGraph["nodes"].([]model.GraphNode) {
		if strings.Contains(node.Name, "$closure") {
			sawClosureNode = true
		}
	}
	if !sawFunctionValueEdge || !sawClosureNode {
		t.Fatalf("expected function_value edge and closure node: edge=%v node=%v",
			sawFunctionValueEdge, sawClosureNode)
	}
}

// fixture: taint-generic-call.go —— 泛型实例化调用还原被调函数（GO-002）。
func TestFixtureGenericInstantiation(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func Identity[T any](v T) T {
	return v
}

func handler(r *http.Request, db *sql.DB) {
	value := Identity[string](r.FormValue("q"))
	_, _ = db.Query(value)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("generic instantiation call should resolve and propagate: %#v", findings)
	}
}

// fixture: taint-pointer-receiver.go —— 指针/值接收者归一（GO-002 验收）。
func TestFixturePointerReceiverDispatch(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

type Store struct{}

func (s *Store) Load(v string, db *sql.DB) {
	_, _ = db.Query(v)
}

func handler(r *http.Request, db *sql.DB) {
	store := &Store{}
	store.Load(r.FormValue("q"), db)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("pointer receiver method call should resolve: %#v", findings)
	}
}

// fixture: sink-argument-context.go —— 上下文参数位不被误判为危险位（GO-012）。
func TestFixtureSinkArgumentContextPositions(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"context"
	"database/sql"
	"net/http"
	"os/exec"
)

func handler(r *http.Request, db *sql.DB, ctx context.Context) {
	tainted := r.FormValue("q")
	_, _ = db.QueryContext(tainted, "select 1")
	_, _ = db.QueryContext(ctx, tainted)
	_ = exec.Command("sh", "-c", tainted)
	_ = exec.CommandContext(ctx, "sh", "-c", tainted)
}
`,
	}, nil)
	sqlFindings := findingsOf(result, "go-sql-injection")
	if len(sqlFindings) != 2 {
		t.Fatalf("expected 2 SQL findings, got %#v", sqlFindings)
	}
	sqlByVerdict := map[string]int{}
	for _, finding := range sqlFindings {
		sqlByVerdict[finding.ProofStatus]++
	}
	if sqlByVerdict["NOT_REACHABLE"] != 1 || sqlByVerdict["PROVEN"] != 1 {
		t.Fatalf("ctx at arg0 must not be treated as the dangerous position: %#v", sqlByVerdict)
	}
	cmdFindings := findingsOf(result, "go-command-injection")
	if len(cmdFindings) != 2 {
		t.Fatalf("expected 2 command findings, got %#v", cmdFindings)
	}
	cmdProven := 0
	for _, finding := range cmdFindings {
		if finding.ProofStatus == "PROVEN" {
			cmdProven++
		}
	}
	if cmdProven != 2 {
		t.Fatalf("sh -c command string at arg2/arg3 must be detected: %#v", cmdFindings)
	}
}

// fixture: sanitizer-same-name-different-package.go —— 自定义同名方法不是净化（GO-013）；
// 包限定名（html.EscapeString）才是内置净化。
func TestFixtureSanitizerSameNameDifferentPackage(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"html"
	"net/http"
)

type Wrapper struct{}

func (Wrapper) ParseInt(value string) string {
	return value
}

func fake(r *http.Request, db *sql.DB) {
	value := Wrapper{}.ParseInt(r.FormValue("q"))
	_, _ = db.Query("select " + value)
}

func real(r *http.Request, db *sql.DB) {
	value := html.EscapeString(r.FormValue("q"))
	_, _ = db.Query("select " + value)
}
`,
	}, map[string]any{
		"rulePack": map[string]any{
			"rules": []any{
				map[string]any{
					"ruleCode":     "custom-parse-check",
					"severity":     "HIGH",
					"sinkPatterns": []any{`\.Query\s*\(`},
				},
			},
		},
	})
	findings := findingsOf(result, "custom-parse-check")
	byMethod := map[string]model.UnifiedFinding{}
	for _, finding := range findings {
		byMethod[finding.MethodName] = finding
	}
	if len(findings) != 2 {
		t.Fatalf("expected fake + real findings, got %#v", findings)
	}
	if byMethod["fake"].ProofStatus != "PROVEN" {
		t.Fatalf("custom same-name method must NOT be treated as sanitizer: %#v", byMethod["fake"])
	}
	if byMethod["real"].ProofStatus != "SANITIZED" {
		t.Fatalf("package-qualified builtin sanitizer should cut the chain: %#v", byMethod["real"])
	}
}

// fixture: source-rule-isolation.go —— 规则 A 的 source 不触发规则 B（GO-014）。
func TestFixtureSourceRuleIsolation(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

func readSecret() string {
	return secretValue
}

var secretValue = "s"

func run() {
	audit.Exec(readSecret())
}
`,
	}, map[string]any{
		"rulePack": map[string]any{
			"rules": []any{
				map[string]any{
					"ruleCode":       "rule-a-with-source",
					"severity":       "HIGH",
					"sourcePatterns": []any{`readSecret\s*\(`},
					"sinkPatterns":   []any{`audit\.Exec\s*\(`},
				},
				map[string]any{
					"ruleCode":     "rule-b-sink-only",
					"severity":     "HIGH",
					"sinkPatterns": []any{`audit\.Exec\s*\(`},
				},
			},
		},
	})
	ruleA := findingsOf(result, "rule-a-with-source")
	ruleB := findingsOf(result, "rule-b-sink-only")
	if len(ruleA) != 1 {
		t.Fatalf("rule A should fire with its own source: %#v", result.Findings)
	}
	if ruleA[0].ProofStatus != "CANDIDATE" && ruleA[0].ProofStatus != "PROVEN" {
		t.Fatalf("unexpected verdict for rule A: %#v", ruleA[0])
	}
	if len(ruleB) != 0 {
		t.Fatalf("rule B must not be triggered by rule A's source pattern: %#v", ruleB)
	}
}

// fixture: same-line-multiple-sinks.go —— 同一行多个 sink 独立定位（GO-010）。
func TestFixtureSameLineMultipleSinks(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handler(r *http.Request, db *sql.DB) {
	userID := r.FormValue("u")
	tenantID := r.FormValue("t")
	_, _ = db.Query("select 1 where u=" + userID); _, _ = db.Query("select 2 where t=" + tenantID)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 2 {
		t.Fatalf("two sinks on one line must yield two findings: %#v", findings)
	}
	if findings[0].FindingKey == findings[1].FindingKey {
		t.Fatalf("same-line sinks must have distinct finding keys: %#v", findings)
	}
	if findings[0].Line != findings[1].Line {
		t.Fatalf("both findings should be on the same line: %#v", findings)
	}
}

// fixture: path-key-collision.go —— 同入口不同中间节点的链有不同 pathKey（GO-008）。
func TestFixturePathKeyCollision(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
	"os"
)

func sink(v string, db *sql.DB) {
	_, _ = db.Query(v)
}

func viaLog(v string, db *sql.DB) {
	sink(v, db)
}

func direct(v string, db *sql.DB) {
	sink(v, db)
}

func entry(r *http.Request, db *sql.DB, viaLogPath bool) {
	v := r.FormValue("q")
	if viaLogPath {
		viaLog(v, db)
	} else {
		direct(v, db)
	}
	_ = os.Getenv("x")
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 {
		t.Fatalf("expected single aggregated finding at sink: %#v", findings)
	}
	chains := findings[0].Chains
	if len(chains) != 2 {
		t.Fatalf("both routes must appear as chains: %#v", chains)
	}
	keys := map[string]bool{}
	nodeSets := map[string]bool{}
	for _, chain := range chains {
		key := chain["pathKey"].(string)
		if keys[key] {
			t.Fatalf("path keys must not collide: %#v", chains)
		}
		keys[key] = true
		nodes := chain["nodes"].([]string)
		signature := strings.Join(nodes, "->")
		if nodeSets[signature] {
			t.Fatalf("node sequences must differ between chains: %#v", chains)
		}
		nodeSets[signature] = true
	}
}

// fixture: worker-inline-preview.go —— 仅内联样例即可分析（GO-001 分析层契约）。
func TestFixtureWorkerInlinePreview(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"Preview.go": `package main

import (
	"database/sql"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	q := r.FormValue("q")
	_, _ = db.Exec(q)
}
`,
	}, nil)
	if result.AnalysisLevel != "AST_HEURISTIC" {
		t.Fatalf("analysisLevel must be declared (GO-003): %#v", result.AnalysisLevel)
	}
	if len(findingsOf(result, "go-sql-injection")) != 1 {
		t.Fatalf("inline preview should detect the injection: %#v", result.Findings)
	}
}

// GO-015：maxPathsPerFinding 控制快照上限并输出截断统计。
func TestFixtureMaxPathsPerFinding(t *testing.T) {
	source := "package app\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n\t\"os\"\n)\n\nfunc sink(v string, db *sql.DB) {\n\t_, _ = db.Query(v)\n}\n\nfunc handler(r *http.Request, db *sql.DB) {\n"
	for index := 0; index < 12; index++ {
		source += "\tsink(os.Getenv(\"V" + string(rune('a'+index)) + "\"), db)\n"
	}
	source += "}\n"
	low := analyzeInline(t, map[string]string{"app.go": source}, map[string]any{
		"options": map[string]any{"maxPathsPerFinding": 3},
	})
	findings := findingsOf(low, "go-sql-injection")
	if len(findings) != 1 {
		t.Fatalf("expected one finding: %#v", findings)
	}
	finding := findings[0]
	if len(finding.Chains) != 3 {
		t.Fatalf("maxPathsPerFinding=3 must cap snapshots at 3: %#v", finding.Chains)
	}
	breakdown := finding.ScoreBreakdown
	if breakdown["totalChainCount"] != 12 || breakdown["returnedChainCount"] != 3 ||
		breakdown["chainsTruncated"] != true {
		t.Fatalf("truncation stats must be transparent: %#v", breakdown)
	}
	high := analyzeInline(t, map[string]string{"app.go": source}, map[string]any{
		"options": map[string]any{"maxPathsPerFinding": 15},
	})
	if got := len(findingsOf(high, "go-sql-injection")[0].Chains); got != 12 {
		t.Fatalf("maxPathsPerFinding=15 must return all 12 chains, got %d", got)
	}
}

// GO-010：代码不变时重复扫描 finding key 稳定。
func TestFixtureFindingKeyStability(t *testing.T) {
	files := map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handler(r *http.Request, db *sql.DB) {
	q := r.FormValue("q")
	_, _ = db.Query(q)
	_, _ = db.Exec(q)
}
`,
	}
	first := analyzeInline(t, files, nil)
	second := analyzeInline(t, files, nil)
	if len(first.Findings) == 0 {
		t.Fatalf("expected findings: %#v", first.Findings)
	}
	for index := range first.Findings {
		if first.Findings[index].FindingKey != second.Findings[index].FindingKey {
			t.Fatalf("finding keys must be stable across runs: %s vs %s",
				first.Findings[index].FindingKey, second.Findings[index].FindingKey)
		}
	}
}

// GO-011：sink 身份仅文本命中时（无类型/包依据）封顶 CANDIDATE 并记 TEXTUAL_MATCH。
func TestFixtureTextualSinkIdentityDegrades(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handler(r *http.Request, untyped any) {
	q := r.FormValue("q")
	// untyped 接收者：目录文本命中 .Query 但身份不可证。
	_, _ = untyped.(interface{ Query(string) }).Query(q)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 {
		t.Fatalf("expected one finding: %#v", findings)
	}
	if findings[0].ProofStatus != "CANDIDATE" ||
		!strings.Contains(findings[0].DegradationReason, "TEXTUAL_MATCH") {
		t.Fatalf("textual sink identity must cap at CANDIDATE with TEXTUAL_MATCH: %#v", findings[0])
	}
}

// GO-012：无目录/规则依据的 sink 参数位（ANY_ARGUMENT）封顶 INCONCLUSIVE。
func TestFixtureUnverifiedArgumentPolicyInconclusive(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import "net/http"

func handler(r *http.Request) {
	q := r.FormValue("q")
	customGate(q)
}

func customGate(v string) {
	audit.Exec(v)
}
`,
	}, map[string]any{
		"rulePack": map[string]any{
			"rules": []any{
				map[string]any{
					"ruleCode":     "custom-anyarg-rule",
					"severity":     "HIGH",
					"sinkPatterns": []any{`customGate\s*\(`},
				},
			},
		},
	})
	findings := findingsOf(result, "custom-anyarg-rule")
	if len(findings) != 1 {
		t.Fatalf("expected one finding: %#v", findings)
	}
	finding := findings[0]
	sink := finding.Evidence[len(finding.Evidence)-1]
	if sink.Attributes["dangerousArgumentPolicy"] != "ANY_ARGUMENT" {
		t.Fatalf("unexpected policy: %#v", sink.Attributes)
	}
	if finding.ProofStatus != "INCONCLUSIVE" ||
		!strings.Contains(finding.DegradationReason, "SINK_ARGUMENT_UNVERIFIED") {
		t.Fatalf("ANY_ARGUMENT must cap at INCONCLUSIVE with cause: %#v", finding)
	}
}


// fixture: source-rule-overlap-builtin.go —— 自定义规则的 source pattern 与内置
// source 目录重叠时，内置 source 仍保持全局作用域（GO-014 内置目录优先）：
// 自定义规则不得把内置 source "私有化"导致内置规则丢失污点源。
func TestFixtureSourceRuleOverlapBuiltinStaysGlobal(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handler(r *http.Request, db *sql.DB) {
	q := r.FormValue("q")
	_, _ = db.Query(q)
	audit.Inspect(q)
}
`,
	}, map[string]any{
		"rulePack": map[string]any{
			"rules": []any{
				// 自定义规则的 source pattern 恰好覆盖内置 source（.FormValue(）。
				map[string]any{
					"ruleCode":       "rule-a-with-source",
					"severity":       "HIGH",
					"sourcePatterns": []any{`\.FormValue\s*\(`},
					"sinkPatterns":   []any{`audit\.Inspect\s*\(`},
				},
				// 内置污点规则未声明任何 source pattern，依赖全局内置目录。
				map[string]any{
					"ruleCode": "go-sql-injection",
					"severity": "CRITICAL",
				},
			},
		},
	})
	ruleA := findingsOf(result, "rule-a-with-source")
	if len(ruleA) != 1 {
		t.Fatalf("rule A should fire with its own source: %#v", result.Findings)
	}
	builtin := findingsOf(result, "go-sql-injection")
	if len(builtin) != 1 {
		t.Fatalf("builtin rule must still see the builtin source even though a custom "+
			"rule pattern overlaps it: %#v", result.Findings)
	}
	if builtin[0].ProofStatus != "PROVEN" || builtin[0].Line != 10 {
		t.Fatalf("builtin rule should PROVEN-match db.Query at line 10: %#v", builtin[0])
	}
}

// fixture: go-xss 收敛 —— 纯常量输出与数值型实参不产生任何 finding；
// 字符串变量污点照常检出（防收敛误伤真阳性）。
func TestFixtureXssNumericAndConstantArgsSuppressed(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"fmt"
	"net/http"
	"strconv"
)

type response struct {
	StatusCode int
	Body       string
}

func handler(w http.ResponseWriter, r *http.Request, resp *response) {
	name := r.URL.Query().Get("name")

	// 纯常量输出：无污点载体，不产生 finding（含否定判定）
	fmt.Fprintln(w, "internal server error")

	// 数值型实参：StatusCode/len/strconv.Itoa 不可能构成标记注入
	fmt.Fprintf(w, "status=%d\n", resp.StatusCode)
	fmt.Fprintf(w, "len=%d\n", len(name))
	fmt.Fprintf(w, "n=%s\n", strconv.Itoa(resp.StatusCode))

	// 真阳性：字符串污点直达输出，必须检出
	fmt.Fprintf(w, "<h1>Hello, %s</h1>", name)
}
`,
	}, nil)
	findings := findingsOf(result, "go-xss")
	if len(findings) != 1 {
		t.Fatalf("expected exactly one xss finding (the real one), got %#v", findings)
	}
	if findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("real reflected xss should stay PROVEN: %#v", findings[0])
	}
}

// fixture: 接收者污点透传 + 多值返回兜底 ——
// out, err := cmd.CombinedOutput()：cmd 由污点命令串构造，其输出应带污点；
// 配合 fmt.Fprintf 变参扩展（危险参数位 1..n-1），链应 PROVEN 贯通。
func TestFixtureReceiverTaintAndVariadicArgs(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"fmt"
	"net/http"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	cmd := exec.Command("sh", "-c", "ping -c 1 "+host)
	out, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Fprintf(w, "error: %v\noutput:\n%s", err, out)
		return
	}
	// 多污点变参：to/amount 在第 3、4 参（目录只声明前两位，需扩展覆盖）
	to := r.FormValue("to")
	amount := r.FormValue("amount")
	fmt.Fprintf(w, "transfer ok: %s -> %s, amount=%s\n", "alice", to, amount)
}
`,
	}, nil)
	findings := findingsOf(result, "go-xss")
	proven := 0
	for _, finding := range findings {
		if finding.ProofStatus == "PROVEN" {
			proven++
		}
	}
	if proven != 2 {
		t.Fatalf("expected 2 PROVEN xss findings (receiver passthrough + variadic args), got %#v", findings)
	}
}

// fixture: 纯十六进制格式化对 go-xss 构成净化 ——
// fmt.Sprintf("%x", h.Sum(nil)) 输出字符集为 [0-9a-f]，不可能携带标记，
// 链判定应为 SANITIZED（证据级），而非 PROVEN。
func TestFixtureHexEncodeSanitizesXss(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"fmt"
	"net/http"
)

type hasher struct{ data []byte }

func newHasher() *hasher            { return &hasher{} }
func (h *hasher) Write(b []byte)    { h.data = append(h.data, b...) }
func (h *hasher) Sum(_ []byte) []byte { return h.data }

func handler(w http.ResponseWriter, r *http.Request) {
	password := r.URL.Query().Get("password")
	h := newHasher()
	h.Write([]byte(password))
	passwordHash := fmt.Sprintf("%x", h.Sum(nil))
	fmt.Fprintf(w, "hash=%s\n", passwordHash)
}
`,
	}, nil)
	findings := findingsOf(result, "go-xss")
	if len(findings) != 1 || findings[0].ProofStatus != "SANITIZED" {
		t.Fatalf("hex-encoded output should be SANITIZED for go-xss, got %#v", findings)
	}
}
