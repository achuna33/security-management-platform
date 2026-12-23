package analyzer

import (
	"testing"
)

// 缺陷6回归：包级全局变量的污点追踪。
// packageVars 此前只服务 go-race-condition 的 read-modify-write 判定，
// 包级 var 被写脏后，同包其他函数读取拿不到污点。

// 正例：A 函数把包级变量写脏，B 函数读取 → sink 检出（CANDIDATE，保守 may-taint）。
func TestPackageGlobalWriteThenReadCarriesTaint(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

var cachedQuery string

func writer(r *http.Request) {
	cachedQuery = r.FormValue("q")
}

func reader(db *sql.DB) {
	_, _ = db.Exec(cachedQuery)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 {
		t.Fatalf("global write→read must carry taint across functions: %#v", result.Findings)
	}
	if findings[0].MethodName != "reader" {
		t.Fatalf("finding should be at the reading function: %#v", findings[0])
	}
	// 保守上下文不敏感：全局来源按 may-taint（possible）处理，封顶 CANDIDATE。
	if findings[0].ProofStatus != "CANDIDATE" {
		t.Fatalf("context-insensitive global taint must stay CANDIDATE: %#v", findings[0])
	}
}

// 正例：子路径写入（全局结构体字段）同样进入全局污点池。
func TestPackageGlobalFieldWriteThenReadCarriesTaint(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

type config struct {
	DSN string
}

var cfg config

func writer(r *http.Request) {
	cfg.DSN = r.FormValue("dsn")
}

func reader(db *sql.DB) {
	_, _ = db.Exec(cfg.DSN)
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 {
		t.Fatalf("global struct field write→read must carry taint: %#v", result.Findings)
	}
}

// 正例：包级 *sql.DB 的声明类型被索引，接收者 sink 身份可证（RECEIVER_TYPED）。
func TestPackageVarTypeResolvesSinkIdentity(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func handler(r *http.Request) {
	_, _ = db.Exec(r.FormValue("q"))
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("package var receiver type should prove the sink identity (PROVEN): %#v", findings)
	}
}

// 负例：局部变量遮蔽包级变量时，遮蔽写入不得污染全局池。
func TestLocalShadowDoesNotPolluteGlobalTaint(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

var cachedQuery string

func shadowWriter(r *http.Request) {
	cachedQuery := "SELECT 1"
	_ = cachedQuery
	_ = r
}

func reader(db *sql.DB) {
	_, _ = db.Exec(cachedQuery)
}
`,
	}, nil)
	if findings := findingsOf(result, "go-sql-injection"); len(findings) != 0 {
		t.Fatalf("shadowed local write must not pollute the global pool: %#v", findings)
	}
}

// 负例：干净包级变量读取不产污点 finding。
func TestCleanGlobalReadProducesNoFinding(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

var cachedQuery = "SELECT 1"

func reader(db *sql.DB) {
	_, _ = db.Exec(cachedQuery)
}

func touch(r *http.Request) {
	_ = r.FormValue("q")
}
`,
	}, nil)
	if findings := findingsOf(result, "go-sql-injection"); len(findings) != 0 {
		t.Fatalf("clean global read must not produce a finding: %#v", findings)
	}
}
