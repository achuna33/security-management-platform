package analyzer

import (
	"context"
	"strings"
	"testing"

	"com.codeaudit/go-analysis-worker/internal/model"
)

// 本文件是 go-deep-taint-tracking-v2 设计 §5.1 的校准样本矩阵：
// 逐 case 断言五档 verdict + 置信度模型值 + chains/scoreBreakdown 契约。

func analyzeSnippet(t *testing.T, files map[string]string, options map[string]any) *model.AnalysisResult {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		writeGoFile(t, root, name, content)
	}
	result, err := New().Analyze(context.Background(), model.AnalysisRequest{
		AnalysisRunID: "taint-v2-run", Engine: "GO_DEEP", ArtifactPath: root, Language: "go",
		AnalyzerOptions: options,
	})
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	return result
}

func findingsByVerdict(result *model.AnalysisResult) map[string]model.UnifiedFinding {
	byVerdict := make(map[string]model.UnifiedFinding)
	for _, finding := range result.Findings {
		byVerdict[finding.ProofStatus] = finding
	}
	return byVerdict
}

// 场景 1：Web 源 → 同函数 sink（贯通）→ PROVEN / 1.0。
func TestTaintV2WebSourceSameFunctionProven(t *testing.T) {
	result := analyzeSnippet(t, map[string]string{
		"go.mod": "module example.com/v2same\n\ngo 1.22\n",
		"handler.go": `package v2same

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
	if len(result.Findings) != 1 {
		t.Fatalf("expected exactly one finding: %#v", result.Findings)
	}
	finding := result.Findings[0]
	if finding.ProofStatus != "PROVEN" || finding.ConfidenceScore != 1.0 {
		t.Fatalf("same-function web source should pin PROVEN/1.0: %#v", finding)
	}
	if finding.AlgorithmVersion != "go-deep-ast-taint/3" {
		t.Fatalf("unexpected algorithmVersion: %q", finding.AlgorithmVersion)
	}
	if len(finding.Chains) != 1 || finding.Chains[0]["sinkConfirmed"] != true ||
		finding.Chains[0]["totalHops"] != 1 {
		t.Fatalf("unexpected chains: %#v", finding.Chains)
	}
	if finding.ScoreBreakdown["basePercent"] != 50 || finding.ScoreBreakdown["sinkConfirmed"] != true {
		t.Fatalf("unexpected scoreBreakdown: %#v", finding.ScoreBreakdown)
	}
}

// 场景 2：Web 源 → 跨 2 函数 → sink → PROVEN / 1.0，chains=1，totalHops=2。
func TestTaintV2WebSourceCrossFunctionProven(t *testing.T) {
	result := analyzeSnippet(t, map[string]string{
		"go.mod": "module example.com/v2cross\n\ngo 1.22\n",
		"handler.go": `package v2cross

import (
	"database/sql"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	runQuery(db, r.URL.Query().Get("q"))
}

func runQuery(db *sql.DB, query string) {
	_, _ = db.Query(query)
}
`,
	}, nil)
	if len(result.Findings) != 1 {
		t.Fatalf("expected exactly one finding: %#v", result.Findings)
	}
	finding := result.Findings[0]
	if finding.ProofStatus != "PROVEN" || finding.ConfidenceScore != 1.0 {
		t.Fatalf("cross-function web source should pin PROVEN/1.0: %#v", finding)
	}
	if len(finding.Chains) != 1 {
		t.Fatalf("expected one chain: %#v", finding.Chains)
	}
	chain := finding.Chains[0]
	if chain["totalHops"] != 2 || chain["propagatedHops"] != 2 || chain["propagatedFraction"] != 1.0 {
		t.Fatalf("unexpected hop accounting: %#v", chain)
	}
	if chain["entryNode"] != "v2cross.Handler" || chain["sinkNode"] != "v2cross.runQuery" {
		t.Fatalf("unexpected entry/sink nodes: %#v", chain)
	}
	// 跨函数参数污点的 SOURCE 步 provenance 应为 CROSS_FUNCTION_PARAM。
	if finding.Evidence[0].Attributes["sourceProvenance"] != "CROSS_FUNCTION_PARAM" {
		t.Fatalf("unexpected source provenance: %#v", finding.Evidence[0].Attributes)
	}
}

// 场景 3：跨函数参数污点（源头函数非 Web 入口、源无法归类）→ CANDIDATE / ≤0.9，
// degradationReason 含 SOURCE_UNCLASSIFIED。
func TestTaintV2AssumedSourceCappedAtCandidate(t *testing.T) {
	result := analyzeSnippet(t, map[string]string{
		"go.mod": "module example.com/v2assumed\n\ngo 1.22\n",
		"handler.go": `package v2assumed

import "database/sql"

func Controller(db *sql.DB) {
	v := readInput()
	runQuery(db, v)
}

func readInput() string { return "x" }

func runQuery(db *sql.DB, q string) {
	_, _ = db.Query(q)
}
`,
	}, map[string]any{
		"rulePack": map[string]any{
			"rules": []any{
				map[string]any{
					"ruleCode":       "custom-unclassified-source",
					"severity":       "HIGH",
					"sourcePatterns": []any{`readInput\s*\(`},
					"sinkPatterns":   []any{`\.Query\s*\(`},
				},
			},
		},
	})
	if len(result.Findings) != 1 {
		t.Fatalf("expected exactly one finding: %#v", result.Findings)
	}
	finding := result.Findings[0]
	if finding.ProofStatus != "CANDIDATE" {
		t.Fatalf("assumed source must cap at CANDIDATE: %#v", finding)
	}
	if finding.ConfidenceScore > 0.9 {
		t.Fatalf("sink-confirmed non-PROVEN must cap at 0.9: %v", finding.ConfidenceScore)
	}
	if !strings.Contains(finding.DegradationReason, "SOURCE_UNCLASSIFIED") {
		t.Fatalf("expected SOURCE_UNCLASSIFIED degradation: %q", finding.DegradationReason)
	}
	if len(finding.Chains) != 1 || finding.Chains[0]["verdict"] != "CANDIDATE" {
		t.Fatalf("unexpected chains: %#v", finding.Chains)
	}
}

// 场景 4：两条路径（一可信源一 assumed）→ 聚合 PROVEN / 1.0（强者 + 钉死），chains=2。
// 注：Web 入口函数签名兜底会把函数内不可归类源归为 WEB_REQUEST，因此 assumed 链
// 必须来自非 Web 入口函数的跨函数参数污点（设计 §3.2 taxonomy）。
func TestTaintV2MultiChainStrongestWins(t *testing.T) {
	result := analyzeSnippet(t, map[string]string{
		"go.mod": "module example.com/v2multi\n\ngo 1.22\n",
		"handler.go": `package v2multi

import "net/http"

func WebEntry(w http.ResponseWriter, r *http.Request) {
	Serve(r.FormValue("a"), "const")
}

func Controller() {
	v := readInput()
	Serve("const", v)
}

func readInput() string { return "x" }

func Serve(a, b string) {
	audit.Exec(a, b)
}
`,
	}, map[string]any{
		"rulePack": map[string]any{
			"rules": []any{
				map[string]any{
					"ruleCode":       "custom-two-arg-sink",
					"severity":       "HIGH",
					"sourcePatterns": []any{`readInput\s*\(`},
					"sinkPatterns":   []any{`audit\.Exec\s*\(`},
					"options":        map[string]any{"sinkArgumentIndices": []any{0, 1}},
				},
			},
		},
	})
	if len(result.Findings) != 1 {
		t.Fatalf("expected exactly one finding: %#v", result.Findings)
	}
	finding := result.Findings[0]
	if finding.ProofStatus != "PROVEN" || finding.ConfidenceScore != 1.0 {
		t.Fatalf("strongest chain should aggregate to PROVEN/1.0: %#v", finding)
	}
	if len(finding.Chains) != 2 {
		t.Fatalf("expected two chains (trusted + assumed): %#v", finding.Chains)
	}
	// chains 排序：PROVEN 优先于 CANDIDATE。
	if finding.Chains[0]["verdict"] != "PROVEN" || finding.Chains[1]["verdict"] != "CANDIDATE" {
		t.Fatalf("chains should be ordered by verdict strength: %#v", finding.Chains)
	}
	if finding.ScoreBreakdown["totalChains"] != 2 || finding.ScoreBreakdown["sinkConfirmedChains"] != 2 {
		t.Fatalf("unexpected scoreBreakdown: %#v", finding.ScoreBreakdown)
	}
}

// 场景 5：全部路径经 sanitizer → SANITIZED / 0.4，evidence 含 TAINT_BREAK 步。
func TestTaintV2AllChainsSanitized(t *testing.T) {
	result := analyzeSnippet(t, map[string]string{
		"go.mod": "module example.com/v2san\n\ngo 1.22\n",
		"handler.go": `package v2san

import (
	"database/sql"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	v := sanitize.Clean(r.FormValue("q"))
	_, _ = db.Query(v)
}
`,
	}, map[string]any{
		"rulePack": map[string]any{
			"rules": []any{
				map[string]any{
					"ruleCode":          "custom-sanitized-rule",
					"severity":          "HIGH",
					"sinkPatterns":      []any{`\.Query\s*\(`},
					"sanitizerPatterns": []any{`sanitize\.Clean\s*\(`},
				},
			},
		},
	})
	if len(result.Findings) != 1 {
		t.Fatalf("expected exactly one finding: %#v", result.Findings)
	}
	finding := result.Findings[0]
	if finding.ProofStatus != "SANITIZED" || finding.ConfidenceScore != 0.4 {
		t.Fatalf("fully sanitized chains should yield SANITIZED/0.4: %#v", finding)
	}
	hasBreak := false
	for _, step := range finding.Evidence {
		if step.Kind == "TAINT_BREAK" && step.Attributes["bindingCause"] == "SANITIZER" {
			hasBreak = true
		}
	}
	if !hasBreak {
		t.Fatalf("expected TAINT_BREAK evidence step: %#v", finding.Evidence)
	}
	if len(finding.Chains) != 1 || finding.Chains[0]["sinkConfirmed"] != false {
		t.Fatalf("sanitized chain must not confirm sink: %#v", finding.Chains)
	}
}

// 场景 6：函数内有污点但未进危险参数位 → NOT_REACHABLE / 0.4。
// （内置 go-sql-injection 的 bind 参数场景由 TestAnalyzeIgnoresTaintedSqlBindArguments 覆盖；
// 这里验证 sink 目录参数位对内置 SQL 上下文变体生效。）
func TestTaintV2QueryContextCatalogArgumentPosition(t *testing.T) {
	files := map[string]string{
		"go.mod": "module example.com/v2ctx\n\ngo 1.22\n",
		"handler.go": `package v2ctx

import (
	"database/sql"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	q := r.FormValue("q")
	_, _ = db.QueryContext(q, "select 1")
}
`,
	}
	// 目录危险位 [1]，污染在第 0 参 → NOT_REACHABLE（目录生效）。
	result := analyzeSnippet(t, files, nil)
	if len(result.Findings) != 1 || result.Findings[0].ProofStatus != "NOT_REACHABLE" ||
		result.Findings[0].ConfidenceScore != 0.4 {
		t.Fatalf("catalog arg position should yield NOT_REACHABLE/0.4: %#v", result.Findings)
	}

	// 规则显式 indices=[0] 覆盖目录 → PROVEN。
	override := analyzeSnippet(t, files, map[string]any{
		"rulePack": map[string]any{
			"rules": []any{
				map[string]any{
					"ruleCode":     "custom-query-ctx",
					"severity":     "HIGH",
					"sinkPatterns": []any{`\.QueryContext\s*\(`},
					"options":      map[string]any{"sinkArgumentIndices": []any{0}},
				},
			},
		},
	})
	if len(override.Findings) != 1 || override.Findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("rule explicit indices should override catalog: %#v", override.Findings)
	}
	sink := override.Findings[0].Evidence[len(override.Findings[0].Evidence)-1]
	if sink.Attributes["dangerousArgumentPolicy"] != "RULE_EXPLICIT" {
		t.Fatalf("unexpected argument policy: %#v", sink.Attributes)
	}
}

// 场景 7：maxCallDepth 截断链上的 sink → INCONCLUSIVE，bindingCauses=[MAX_CALL_DEPTH]，
// Web 入口 gapCredit 生效。
func TestTaintV2MaxCallDepthTruncationInconclusive(t *testing.T) {
	result := analyzeSnippet(t, map[string]string{
		"go.mod": "module example.com/v2depth\n\ngo 1.22\n",
		"handler.go": `package v2depth

import (
	"database/sql"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	q := r.URL.Query().Get("q")
	Relay(q, db)
}

func Relay(q string, db *sql.DB) {
	Pass(q)
	_, _ = db.Query("select 1")
}

func Pass(s string) {}
`,
	}, map[string]any{
		"options": map[string]any{"maxCallDepth": 1},
	})
	if len(result.Findings) != 1 {
		t.Fatalf("expected exactly one INCONCLUSIVE finding: %#v", result.Findings)
	}
	finding := result.Findings[0]
	if finding.ProofStatus != "INCONCLUSIVE" {
		t.Fatalf("truncated chain should yield INCONCLUSIVE: %#v", finding)
	}
	if finding.DegradationReason != "MAX_CALL_DEPTH" {
		t.Fatalf("unexpected degradationReason: %q", finding.DegradationReason)
	}
	if finding.ScoreBreakdown["gapCreditRatio"] != 0.5 {
		t.Fatalf("web entry gapCredit should apply: %#v", finding.ScoreBreakdown)
	}
	if finding.ScoreBreakdown["propagationRatio"] != 0.0 {
		t.Fatalf("negative snapshot ratio must be 0: %#v", finding.ScoreBreakdown)
	}
	if len(finding.Chains) != 1 || finding.Chains[0]["propagatedFraction"] != 0.0 {
		t.Fatalf("negative pseudo-chain fraction must be 0: %#v", finding.Chains)
	}
	// base 50 + (100-50)×0.5 = 75 → 0.75（未命中 sink，无 0.9 封顶之外的钉死）。
	if finding.ConfidenceScore != 0.75 {
		t.Fatalf("unexpected confidence: %v", finding.ConfidenceScore)
	}
	if !hasWarning(result.Warnings, "GO_MAX_CALL_DEPTH_REACHED") {
		t.Fatalf("expected depth warning: %#v", result.Warnings)
	}
}

// 场景 8：http.NewRequest 污染 url(第1参) → PROVEN；污染 method(第0参) → NOT_REACHABLE。
func TestTaintV2HTTPNewRequestURLArgumentPosition(t *testing.T) {
	result := analyzeSnippet(t, map[string]string{
		"go.mod": "module example.com/v2ssrf\n\ngo 1.22\n",
		"handler.go": `package v2ssrf

import "net/http"

func TaintedURL(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("u")
	_, _ = http.NewRequest("GET", u, nil)
}

func TaintedMethod(w http.ResponseWriter, r *http.Request) {
	m := r.URL.Query().Get("m")
	_, _ = http.NewRequest(m, "https://example.com", nil)
}
`,
	}, nil)
	if len(result.Findings) != 2 {
		t.Fatalf("expected PROVEN + NOT_REACHABLE findings: %#v", result.Findings)
	}
	byMethod := make(map[string]model.UnifiedFinding)
	for _, finding := range result.Findings {
		if finding.RuleCode != "go-ssrf" {
			t.Fatalf("unexpected rule: %#v", finding)
		}
		byMethod[finding.MethodName] = finding
	}
	if byMethod["TaintedURL"].ProofStatus != "PROVEN" {
		t.Fatalf("tainted url arg should be PROVEN: %#v", byMethod["TaintedURL"])
	}
	if byMethod["TaintedMethod"].ProofStatus != "NOT_REACHABLE" {
		t.Fatalf("tainted method arg should be NOT_REACHABLE: %#v", byMethod["TaintedMethod"])
	}
}

// 场景 9：污点流经未解析调用（接口方法），sink 未命中危险位 → INCONCLUSIVE（不误否定）。
func TestTaintV2UnresolvedCallInconclusive(t *testing.T) {
	result := analyzeSnippet(t, map[string]string{
		"go.mod": "module example.com/v2unresolved\n\ngo 1.22\n",
		"handler.go": `package v2unresolved

import (
	"database/sql"
	"net/http"
)

type Executor interface {
	Run(string)
}

func Handler(w http.ResponseWriter, r *http.Request, db *sql.DB, exec Executor) {
	q := r.FormValue("q")
	exec.Run(q)
	_, _ = db.ExecContext(noopCtx(), "select 1")
}

func noopCtx() interface{} { return nil }
`,
	}, nil)
	if len(result.Findings) != 1 {
		t.Fatalf("expected exactly one finding: %#v", result.Findings)
	}
	finding := result.Findings[0]
	if finding.ProofStatus != "INCONCLUSIVE" ||
		!strings.Contains(finding.DegradationReason, "UNRESOLVED_CALL") {
		t.Fatalf("unresolved call should downgrade to INCONCLUSIVE: %#v", finding)
	}
}

// 场景 10：开关关闭（emitNegativeVerdicts=false）→ 回退为不产否定 finding 的现状行为。
func TestTaintV2NegativeVerdictsSwitchOff(t *testing.T) {
	files := map[string]string{
		"go.mod": "module example.com/v2switch\n\ngo 1.22\n",
		"handler.go": `package v2switch

import (
	"database/sql"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	id := r.URL.Query().Get("id")
	_, _ = db.Query("select * from users where id = ?", id)
}
`,
	}
	on := analyzeSnippet(t, files, nil)
	if len(on.Findings) != 1 || on.Findings[0].ProofStatus != "NOT_REACHABLE" {
		t.Fatalf("default should emit NOT_REACHABLE: %#v", on.Findings)
	}
	off := analyzeSnippet(t, files, map[string]any{
		"options": map[string]any{"emitNegativeVerdicts": false},
	})
	if len(off.Findings) != 0 {
		t.Fatalf("switch off should suppress negative findings: %#v", off.Findings)
	}
}
