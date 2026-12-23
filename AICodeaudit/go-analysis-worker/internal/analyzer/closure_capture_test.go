package analyzer

import (
	"strings"
	"testing"

	"com.codeaudit/go-analysis-worker/internal/model"
)

// 缺陷2回归：闭包 / goroutine 的污点传播。
//   - 捕获变量：`q := r.FormValue(...); go func(){ db.Exec(q) }()` 此前闭包体拿不到
//     宿主变量污点（合成函数只从自身形参播种）；
//   - 立即调用：`func(s string){...}(tainted)` 此前 Fun 是 FuncLit，调用解析为
//     unresolved，实参污点不进形参；
//   - 变量绑定调用：`f := func(s){...}; f(tainted)`（回归护栏，先前已支持）。

// 正例：goroutine 闭包捕获宿主污点变量 → 闭包体内 sink 检出。
func TestGoroutineClosureCaptureCarriesTaint(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handler(r *http.Request, db *sql.DB) {
	q := r.FormValue("q")
	go func() {
		_, _ = db.Exec(q)
	}()
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("captured variable must carry taint into the goroutine closure: %#v", findings)
	}
	if !strings.Contains(findings[0].MethodName, "$closure") {
		t.Fatalf("finding should be attributed to the closure function: %#v", findings[0])
	}
	sawCaptureStep := false
	for _, step := range findings[0].Evidence {
		if step.Kind == "PROPAGATION_CAPTURE" {
			sawCaptureStep = true
		}
	}
	if !sawCaptureStep {
		t.Fatalf("capture propagation should emit PROPAGATION_CAPTURE evidence: %#v", findings[0].Evidence)
	}
}

// 正例：闭包立即调用 `func(s string){...}(tainted)` 的实参进形参。
func TestClosureImmediateInvocationPropagatesArgTaint(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handler(r *http.Request, db *sql.DB) {
	func(v string) {
		_, _ = db.Exec(v)
	}(r.FormValue("q"))
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("immediate closure invocation must propagate the argument: %#v", findings)
	}
}

// 正例：defer 闭包捕获宿主污点变量。
func TestDeferredClosureCaptureCarriesTaint(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handler(r *http.Request, db *sql.DB) {
	q := r.FormValue("q")
	defer func() {
		_, _ = db.Exec(q)
	}()
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("deferred closure capture must carry taint: %#v", findings)
	}
}

// 正例：嵌套闭包捕获链——宿主变量经外层闭包传入最内层闭包体。
func TestNestedClosureCaptureChain(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handler(r *http.Request, db *sql.DB) {
	q := r.FormValue("q")
	go func() {
		go func() {
			_, _ = db.Exec(q)
		}()
	}()
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("nested closure capture chain must propagate: %#v", findings)
	}
}

// 正例（回归护栏）：变量绑定的闭包按调用点实参传播。
func TestBoundClosureCallPropagatesArgTaint(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handler(r *http.Request, db *sql.DB) {
	f := func(s string) {
		_, _ = db.Exec(s)
	}
	f(r.FormValue("q"))
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("bound closure call must propagate the argument: %#v", findings)
	}
}

// 负例：捕获干净变量不得产生污点（不引入误报）。
func TestCleanClosureCaptureProducesNoFinding(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handler(r *http.Request, db *sql.DB) {
	q := "SELECT 1"
	go func() {
		_, _ = db.Exec(q)
	}()
	_, _ = r.FormValue("unused")
}
`,
	}, nil)
	if findings := findingsOf(result, "go-sql-injection"); len(findings) != 0 {
		t.Fatalf("clean capture must not produce a finding: %#v", findings)
	}
}

// 深度帽：嵌套闭包捕获链在 maxCallDepth 处截断，不无限展开。
func TestClosureCaptureRespectsMaxCallDepth(t *testing.T) {
	chain := "_, _ = db.Exec(q)"
	for i := 0; i < 20; i++ {
		chain = "go func() { " + chain + " }()"
	}
	result := analyzeInline(t, map[string]string{
		"app.go": "package app\n\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\n" +
			"func handler(r *http.Request, db *sql.DB) {\n\tq := r.FormValue(\"q\")\n\t" +
			chain + "\n}\n",
	}, nil)
	// 不要求报出/不报出：只断言分析终止（不 hang、不 panic）且调用深度帽记账生效。
	if result == nil {
		t.Fatal("analysis must complete")
	}
	var edges int
	if list, ok := result.CallGraph["edges"].([]model.GraphEdge); ok {
		edges = len(list)
	}
	if edges == 0 {
		t.Fatal("call graph must be produced")
	}
}
