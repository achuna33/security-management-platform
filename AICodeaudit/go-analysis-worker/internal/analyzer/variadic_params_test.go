package analyzer

import (
	"testing"
)

// 缺陷3回归：变参形参绑定。`func f(args ...string)` 的第 2+ 个实参此前被
// `index >= len(params)` 直接丢弃，变参位置的第 2 个污点实参不进形参。

// 正例：变参第 2 个实参携带污点 → 形参（末位）承载污点 → sink 检出。
func TestVariadicSecondArgumentCarriesTaint(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func variadicSink(db *sql.DB, args ...string) {
	_, _ = db.Exec(args[0])
}

func handler(r *http.Request, db *sql.DB) {
	variadicSink(db, "constant", r.FormValue("q"))
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("second variadic argument must bind to the variadic param: %#v", findings)
	}
}

// 正例：多个变参实参同时携带污点（全部并入变参形参）。
func TestVariadicAllArgumentsCarryTaint(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func variadicSink(db *sql.DB, args ...string) {
	_, _ = db.Exec(args[0])
}

func handler(r *http.Request, db *sql.DB) {
	variadicSink(db, r.FormValue("a"), r.FormValue("b"), r.FormValue("c"))
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("all variadic arguments must merge into the variadic param: %#v", findings)
	}
}

// 负例：变参实参全为常量 → 不产污点 finding。
func TestVariadicConstantArgumentsProduceNoFinding(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func variadicSink(db *sql.DB, args ...string) {
	_, _ = db.Exec(args[0])
}

func handler(r *http.Request, db *sql.DB) {
	variadicSink(db, "a", "b", "c")
	_ = r
}
`,
	}, nil)
	if findings := findingsOf(result, "go-sql-injection"); len(findings) != 0 {
		t.Fatalf("clean variadic arguments must not produce findings: %#v", findings)
	}
}

// 混合形态：固定形参在前、变参在后，各自按位绑定。
func TestVariadicFixedAndVariadicPositionsBindSeparately(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func mixed(db *sql.DB, query string, rest ...string) {
	_, _ = db.Exec(query + rest[0])
}

func handler(r *http.Request, db *sql.DB) {
	mixed(db, "SELECT "+r.FormValue("q"), r.FormValue("x"))
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("fixed and variadic positions must bind separately: %#v", findings)
	}
}
