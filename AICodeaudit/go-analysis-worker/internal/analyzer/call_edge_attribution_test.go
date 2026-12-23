package analyzer

import (
	"strings"
	"testing"

	"com.codeaudit/go-analysis-worker/internal/model"
)

// 缺陷5回归：闭包体内的调用边只归属最内层包含它的函数/闭包。
// 此前 indexCalls 用 ast.Inspect 遍历宿主函数体不跳过 FuncLit，
// 闭包内的调用同时产生 host→callee 与 closure→callee 双边。

// 正例：闭包内调用的边只挂闭包节点。
func TestClosureCallEdgesAttributedToInnermostFunction(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func sink(v string, db *sql.DB) {
	_, _ = db.Exec(v)
}

func handler(r *http.Request, db *sql.DB) {
	q := r.FormValue("q")
	go func() {
		sink(q, db)
	}()
}
`,
	}, nil)
	edges := result.CallGraph["edges"].([]model.GraphEdge)
	var hostToSink, closureToSink int
	for _, edge := range edges {
		if !strings.Contains(edge.CalleeID, "sink") {
			continue
		}
		if strings.Contains(edge.CallerID, "$closure") {
			closureToSink++
		} else if strings.Contains(edge.CallerID, "handler") {
			hostToSink++
		}
	}
	if hostToSink != 0 || closureToSink != 1 {
		t.Fatalf("sink call inside closure must belong to the closure only: hostEdges=%d closureEdges=%d edges=%#v",
			hostToSink, closureToSink, edges)
	}
}

// 正例：宿主体内的调用仍归宿主（修复不得误伤宿主调用边）。
func TestHostCallEdgesUnaffected(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func sink(v string, db *sql.DB) {
	_, _ = db.Exec(v)
}

func handler(r *http.Request, db *sql.DB) {
	sink(r.FormValue("q"), db)
	go func() {
		sink("cleanup", db)
	}()
}
`,
	}, nil)
	edges := result.CallGraph["edges"].([]model.GraphEdge)
	var hostToSink, closureToSink int
	for _, edge := range edges {
		if !strings.Contains(edge.CalleeID, "sink") {
			continue
		}
		if strings.Contains(edge.CallerID, "$closure") {
			closureToSink++
		} else if strings.Contains(edge.CallerID, "handler") {
			hostToSink++
		}
	}
	if hostToSink != 1 || closureToSink != 1 {
		t.Fatalf("host and closure edges must be attributed separately: hostEdges=%d closureEdges=%d edges=%#v",
			hostToSink, closureToSink, edges)
	}
}

// 正例：立即调用闭包产生宿主→闭包边（宿主拥有该调用表达式）。
func TestImmediateInvocationEdgeBelongsToHost(t *testing.T) {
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
	edges := result.CallGraph["edges"].([]model.GraphEdge)
	sawHostToClosure := false
	for _, edge := range edges {
		if strings.Contains(edge.CallerID, "handler") &&
			!strings.Contains(edge.CallerID, "$closure") &&
			strings.Contains(edge.CalleeID, "$closure") {
			sawHostToClosure = true
		}
	}
	if !sawHostToClosure {
		t.Fatalf("immediate invocation call edge should belong to the host: %#v", edges)
	}
}
