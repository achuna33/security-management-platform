package analyzer

import (
	"testing"
)

// 缺陷1回归：类型断言 `x.(T)` 的结果必须继承被断言表达式的污点。
// websocket/ctx.Value 场景常见的 `v, ok := data["k"].(string)` 此前把 v 当干净值，
// 断言之后的 sink 链路整体断链。

// 正例：污点容器经索引 + 类型断言到达 sink → 必须检出。
func TestTypeAssertCarriesTaintIntoSink(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handle(r *http.Request, db *sql.DB) {
	var data map[string]string
	data["name"] = r.FormValue("name")
	name, _ := data["name"].(string)
	_, _ = db.Query("SELECT * FROM users WHERE name='" + name + "'")
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 {
		t.Fatalf("asserted value must inherit the tainted container's origin: %#v", result.Findings)
	}
	if findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("assertion passthrough chain should stay PROVEN: %#v", findings[0])
	}
}

// 正例变体：直接对污点调用结果断言（ctx.Value 形态）。
func TestTypeAssertOnCallResultCarriesTaint(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func handle(r *http.Request, db *sql.DB) {
	raw := r.Context().Value("uid")
	uid, _ := raw.(string)
	_, _ = db.Query("SELECT * FROM users WHERE id='" + uid + "'")
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("assertion on tainted call result must keep the chain: %#v", findings)
	}
}

// 负例：干净值断言不得产生污点；comma-ok 的 ok 位是布尔判定，不得承载数据污点。
func TestTypeAssertCleanValueProducesNoFinding(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

var store = map[string]string{"uid": "1001"}

func handle(r *http.Request, db *sql.DB) {
	uid, ok := store["uid"].(string)
	_ = ok
	_, _ = db.Query("SELECT * FROM users WHERE id='" + uid + "'")
}
`,
	}, nil)
	if findings := findingsOf(result, "go-sql-injection"); len(findings) != 0 {
		t.Fatalf("clean asserted value must not produce a finding: %#v", findings)
	}
}
