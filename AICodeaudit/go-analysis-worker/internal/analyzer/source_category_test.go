package analyzer

import (
	"context"
	"strings"
	"testing"

	"com.codeaudit/go-analysis-worker/internal/model"
)

// TODO-138：Web 输入源细档与裸请求体读取回归。
// Header/Cookie 与参数/请求体同为攻击者可控输入面；裸 io.ReadAll(r.Body)
// 此前完全不是源（漏判），修复后归 WEB_REQUEST + HTTP_BODY。
func TestAnalyzeBodyReadIsWebRequestSource(t *testing.T) {
	root := t.TempDir()
	writeGoFile(t, root, "go.mod", "module example.com/audit\n\ngo 1.22\n")
	writeGoFile(t, root, "handler.go", `package audit

import (
	"database/sql"
	"io"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	body, _ := io.ReadAll(r.Body)
	runQuery(db, string(body))
}

func runQuery(db *sql.DB, query string) {
	_, _ = db.Query(query)
}
`)

	result, err := New().Analyze(context.Background(), model.AnalysisRequest{
		AnalysisRunID:    "test-run",
		Engine:           "GO_DEEP",
		ArtifactPath:     root,
		Language:         "go",
		ModelPackVersion: "test-pack",
	})
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("Findings = %#v", result.Findings)
	}
	finding := result.Findings[0]
	if finding.RuleCode != "go-sql-injection" {
		t.Fatalf("unexpected finding: %#v", finding)
	}
	src := finding.Evidence[0]
	if src.Role != "SOURCE" {
		t.Fatalf("unexpected evidence[0]: %#v", src)
	}
	if got := src.Attributes["sourceKind"]; got != "WEB_REQUEST" {
		t.Fatalf("sourceKind = %v, want WEB_REQUEST", got)
	}
	if got := src.Attributes["sourceCategory"]; got != "HTTP_BODY" {
		t.Fatalf("sourceCategory = %v, want HTTP_BODY", got)
	}
}

func TestAnalyzeHeaderReadCarriesHeaderCategory(t *testing.T) {
	root := t.TempDir()
	writeGoFile(t, root, "go.mod", "module example.com/audit\n\ngo 1.22\n")
	writeGoFile(t, root, "handler.go", `package audit

import (
	"database/sql"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	token := r.Header.Get("X-Token")
	runQuery(db, token)
}

func runQuery(db *sql.DB, query string) {
	_, _ = db.Query(query)
}
`)

	result, err := New().Analyze(context.Background(), model.AnalysisRequest{
		AnalysisRunID:    "test-run",
		Engine:           "GO_DEEP",
		ArtifactPath:     root,
		Language:         "go",
		ModelPackVersion: "test-pack",
	})
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("Findings = %#v", result.Findings)
	}
	src := result.Findings[0].Evidence[0]
	if got := src.Attributes["sourceKind"]; got != "WEB_REQUEST" {
		t.Fatalf("sourceKind = %v, want WEB_REQUEST", got)
	}
	if got := src.Attributes["sourceCategory"]; got != "HTTP_HEADER" {
		t.Fatalf("sourceCategory = %v, want HTTP_HEADER", got)
	}
}

func TestClassifySourceCategoryIndicatorTable(t *testing.T) {
	cases := map[string]string{
		"r.header.get(\"x\")":         "HTTP_HEADER",
		"echo.getheader(\"x\")":       "HTTP_HEADER",
		"r.cookie(\"sid\")":           "COOKIE",
		"router.pathvalue(\"id\")":    "PATH_VARIABLE",
		"c.formfile(\"f\")":           "FILE_UPLOAD",
		"multipart.newreader(...)":    "FILE_UPLOAD",
		"c.bind(&payload)":            "HTTP_BODY",
		"io.readall(r.body)":          "HTTP_BODY",
		"r.url.query().get(\"q\")":    "HTTP_PARAMETER",
		"c.param(\"q\")":              "HTTP_PARAMETER",
		"r.formvalue(\"q\")":          "HTTP_PARAMETER",
		"os.getenv(\"secret\")":       "",
		"json.unmarshal(b, &v)":       "",
	}
	for expr, want := range cases {
		if got := classifySourceCategory(strings.ReplaceAll(expr, " ", "")); got != want {
			t.Fatalf("classifySourceCategory(%q) = %q, want %q", expr, got, want)
		}
	}
}

func TestBodyReadSourceCall(t *testing.T) {
	if !bodyReadSourceCall("io.readall(r.body)") {
		t.Fatal("io.ReadAll(r.Body) 应判定为裸请求体读取源")
	}
	if !bodyReadSourceCall("ioutil.readall(req.body)") {
		t.Fatal("ioutil.ReadAll(req.Body) 应判定为裸请求体读取源")
	}
	if bodyReadSourceCall("io.readall(resp.json)") {
		t.Fatal("非 body 目标的 ReadAll 不应命中")
	}
	if bodyReadSourceCall("x.readallbody(y)") {
		t.Fatal("readallbody 不是 ReadAll 调用")
	}
}
