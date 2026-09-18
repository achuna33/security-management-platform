package analyzer

import "testing"

func TestAnalyzeDetectsRandReceiverAndDocumentWeakHashFixture(t *testing.T) {
	result := analyzeFixture(t, "weak.go", `package rules

import (
	"fmt"
	mrand "math/rand"
)

func Vulnerable() string {
	rng := mrand.New(mrand.NewSource(42))
	token := fmt.Sprintf("%016x", rng.Int63())
	h := newMD5()
	return token + fmt.Sprint(h)
}

func newMD5() interface{ Write([]byte) (int, error) } {
	return nil
}
`)
	if matched := findingsByRule(result, "go-weak-random"); len(matched) != 1 {
		t.Fatalf("expected rand.Rand receiver finding, got %#v", result.Findings)
	}
	if matched := findingsByRule(result, "go-weak-crypto"); len(matched) != 1 {
		t.Fatalf("expected newMD5 finding, got %#v", result.Findings)
	}
}

// missingRulesFixture 覆盖 5 个新增检测器（CSRF/反序列化/信息泄露/模板注入/IDOR）的最小形态。
const missingRulesFixture = `package missing

import (
	"bytes"
	"encoding/gob"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime/debug"
	"text/template"
)

func CsrfVulnerable(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	to := r.FormValue("to")
	_ = user
	_ = to
	balance -= 1
}

func DeserializeVulnerable(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	dec := gob.NewDecoder(bytes.NewReader(body))
	_ = dec
}

func InfoLeakVulnerable(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, os.Getenv("API_KEY"))
	http.Error(w, fmt.Sprintf("PANIC: %v\nSTACK:\n%s", "x", debug.Stack()), 500)
}

func TemplateVulnerable(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	tmpl, _ := template.New("hello").Parse("Hello, " + name + "!")
	_ = tmpl
}

func IdorVulnerable(w http.ResponseWriter, r *http.Request) {
	idStr := r.URL.Query().Get("user_id")
	_ = idStr
	user := users[id]
	fmt.Fprintf(w, "%s", user.SSN)
}

var balance int
var users = map[int]struct{ SSN string }{}
func currentUser(r *http.Request) string { return "" }
`

func TestAnalyzeDetectsMissingGoWebSecurityRules(t *testing.T) {
	result := analyzeSnippet(t, map[string]string{
		"go.mod":     "module example.com/missing-rules\n\ngo 1.22\n",
		"handler.go": missingRulesFixture,
	}, nil)
	for _, ruleCode := range []string{
		"go-csrf",
		"go-insecure-deserialization",
		"go-information-leak",
		"go-template-injection",
		"go-idor",
	} {
		if matched := findingsByRule(result, ruleCode); len(matched) == 0 {
			t.Fatalf("expected %s finding, all findings = %#v", ruleCode, result.Findings)
		}
	}
}

// 回归：http.Error + fmt.Sprintf 回显 err/SQL 的 CWE-209 形态必须命中
// （此前 informationLeakCall 在 ToLower 后的文本里查 "fmt.Sprintf("，分支永假）。
func TestAnalyzeDetectsInformationLeakErrorEcho(t *testing.T) {
	result := analyzeFixture(t, "infoleak.go", `package rules

import (
	"fmt"
	"net/http"
)

func Vulnerable(w http.ResponseWriter, r *http.Request) {
	_, err := doQuery()
	if err != nil {
		http.Error(w, fmt.Sprintf("Query failed: %v\nSQL: SELECT nonexistent_column FROM users", err), http.StatusInternalServerError)
		return
	}
}

func doQuery() (int, error) { return 0, nil }
`)
	if matched := findingsByRule(result, "go-information-leak"); len(matched) == 0 {
		t.Fatalf("expected error-echo information leak finding, all findings = %#v", result.Findings)
	}
}

// 回归：非模板包的 .Parse（url.Parse）不得报模板注入；
// 同文件内模板包变量的 Parse 动态入参仍须命中（此前任意 .Parse 都命中）。
func TestTemplateInjectionScopesToTemplatePackage(t *testing.T) {
	result := analyzeFixture(t, "parse.go", `package rules

import (
	"html/template"
	"net/http"
	"net/url"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	u, _ := url.Parse(target)
	_ = u

	name := r.URL.Query().Get("name")
	tmpl := template.New("hello")
	parsed, _ := tmpl.Parse("Hello, " + name + "!")
	_ = parsed
}
`)
	matched := findingsByRule(result, "go-template-injection")
	if len(matched) != 1 {
		t.Fatalf("expected exactly one template injection finding, got %#v", matched)
	}
	if matched[0].Line == 0 || matched[0].MethodName != "Handler" {
		t.Fatalf("unexpected finding location: %#v", matched[0])
	}
}

// 回归：平台扫描经 rulePack 下发规则（非 worker 默认表），5 个新增检测器
// 必须能仅凭 pack 内的规则键触发，否则目录/种子缺失会导致线上漏检。
func TestAnalyzeDetectsCsrfWithoutFixtureTokens(t *testing.T) {
	result := analyzeFixture(t, "csrf.go", `package rules

import "net/http"

func UpdateProfile(w http.ResponseWriter, r *http.Request) {
	_, _ = r.Cookie("session")
	email := r.PostFormValue("email")
	saveProfile(email)
}

func saveProfile(email string) {}
`)
	if matched := findingsByRule(result, "go-csrf"); len(matched) == 0 {
		t.Fatalf("expected CSRF finding without balance/transfer tokens, all findings = %#v", result.Findings)
	}
}

func TestAnalyzeDetectsIdorWithoutSsnFixture(t *testing.T) {
	result := analyzeFixture(t, "idor.go", `package rules

import (
	"fmt"
	"net/http"
)

func ShowAccount(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rec := findRecordByID(id)
	fmt.Fprint(w, rec.Email)
}

type record struct{ Email string }

func findRecordByID(id string) record { return record{} }
`)
	if matched := findingsByRule(result, "go-idor"); len(matched) == 0 {
		t.Fatalf("expected IDOR finding without ssn/user_id tokens, all findings = %#v", result.Findings)
	}
}

func TestAnalyzeStillDetectsGoVulnStyleCsrfAndIdor(t *testing.T) {
	result := analyzeSnippet(t, map[string]string{
		"go.mod":     "module example.com/missing-rules\n\ngo 1.22\n",
		"handler.go": missingRulesFixture,
	}, nil)
	if matched := findingsByRule(result, "go-csrf"); len(matched) == 0 {
		t.Fatalf("go_vuln-style CSRF fixture should still hit, all findings = %#v", result.Findings)
	}
	if matched := findingsByRule(result, "go-idor"); len(matched) == 0 {
		t.Fatalf("go_vuln-style IDOR fixture should still hit, all findings = %#v", result.Findings)
	}
}

func TestNewConstructorDoesNotImplyRandExceptMathRand(t *testing.T) {
	result := analyzeFixture(t, "ctors.go", `package rules

import (
	"errors"
	"html/template"
	"net/http"
)

func Handler(w http.ResponseWriter, r *http.Request) {
	err := errors.New("boom")
	tmpl := template.New("hello")
	parsed, _ := tmpl.Parse("ok")
	_, _ = err, parsed
}
`)
	if matched := findingsByRule(result, "go-weak-random"); len(matched) != 0 {
		t.Fatalf("errors.New / template.New must not be treated as rand.Rand: %#v", matched)
	}
}

func TestAnalyzeRunsNewDetectorsFromRulePack(t *testing.T) {
	rules := make([]any, 0, 5)
	for _, code := range []string{
		"go-csrf", "go-insecure-deserialization", "go-information-leak",
		"go-template-injection", "go-idor",
	} {
		rules = append(rules, map[string]any{"ruleCode": code, "name": code})
	}
	result := analyzeSnippet(t, map[string]string{
		"go.mod":     "module example.com/rulepack\n\ngo 1.22\n",
		"handler.go": missingRulesFixture,
	}, map[string]any{"rulePack": map[string]any{"rules": rules}})
	for _, ruleCode := range []string{
		"go-csrf",
		"go-insecure-deserialization",
		"go-information-leak",
		"go-template-injection",
		"go-idor",
	} {
		if matched := findingsByRule(result, ruleCode); len(matched) == 0 {
			t.Fatalf("expected %s finding from rulePack, all findings = %#v", ruleCode, result.Findings)
		}
	}
}
