package analyzer

import (
	"strings"
	"testing"

	"com.codeaudit/go-analysis-worker/internal/model"
)

// 缺陷4回归：嵌入 struct 的提升方法与嵌入字段链。
// 字段表此前只登记具名字段、方法匹配按接收者名直接相等，
// `s.Embedded.M()` / `s.M()`（经嵌入）与 `s.Embedded.Field` 全部不可解析。

// 正例：提升方法调用（嵌入类型的方法经宿主类型以 s.M() 调用）→ 跨函数传播。
func TestPromotedMethodResolvesAcrossEmbedding(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

type BaseStore struct{}

func (BaseStore) Save(v string, db *sql.DB) {
	_, _ = db.Exec(v)
}

type UserServer struct {
	BaseStore
}

func handler(r *http.Request, srv *UserServer, db *sql.DB) {
	srv.Save(r.FormValue("q"), db)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("promoted method call must resolve and propagate: %#v", findings)
	}
	edges := result.CallGraph["edges"].([]model.GraphEdge)
	resolved := false
	for _, edge := range edges {
		if strings.Contains(edge.CalleeID, "BaseStore.Save") &&
			strings.Contains(edge.CallerID, "handler") {
			resolved = true
		}
	}
	if !resolved {
		t.Fatalf("expected handler→BaseStore.Save call edge: %#v", edges)
	}
}

// 正例：方法值绑定到提升方法（h := s.M 后调用）。
func TestPromotedMethodValueBinding(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

type Base struct{}

func (Base) Save(v string, db *sql.DB) {
	_, _ = db.Exec(v)
}

type Wrapper struct {
	Base
}

func handler(r *http.Request, w *Wrapper, db *sql.DB) {
	save := w.Save
	save(r.FormValue("q"), db)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("promoted method value binding must resolve: %#v", findings)
	}
}

// 正例：嵌入字段链 receiver（o.Svc.Repo.FindByID）逐段经字段表/嵌入链解析类型。
func TestEmbeddedFieldChainReceiverCall(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

type Repo struct{}

func (Repo) FindByID(id string, db *sql.DB) {
	_, _ = db.Exec(id)
}

type Service struct {
	Repo
}

type Outer struct {
	Svc Service
}

func handler(r *http.Request, o *Outer, db *sql.DB) {
	o.Svc.Repo.FindByID(r.FormValue("id"), db)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("chained embedded field receiver must resolve: %#v", findings)
	}
}

// 环保护：互嵌类型（A 嵌 B、B 嵌 A）不得导致分析 hang/栈溢出。
func TestEmbeddedCycleDoesNotExplode(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

type A struct {
	B
}

type B struct {
	A
}

func (A) Save(v string, db *sql.DB) {
	_, _ = db.Exec(v)
}

func handler(r *http.Request, s *A, db *sql.DB) {
	s.Save(r.FormValue("q"), db)
	_ = s.Missing
}
`,
	}, nil)
	// 分析必须完成；A 直属方法命中即视为解析成功（环上的同名方法命中其一即可）。
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 {
		t.Fatalf("analysis must complete on embedding cycle: %#v", result.Findings)
	}
}
