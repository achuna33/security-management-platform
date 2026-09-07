package analyzer

import (
	"context"
	"testing"

	"com.codeaudit/go-analysis-worker/internal/model"
)

func analyzeFixture(t *testing.T, fileName, source string) *model.AnalysisResult {
	t.Helper()
	root := t.TempDir()
	writeGoFile(t, root, "go.mod", "module example.com/rules\n\ngo 1.22\n")
	writeGoFile(t, root, fileName, source)
	result, err := New().Analyze(context.Background(), model.AnalysisRequest{
		AnalysisRunID: "rules-run", Engine: "GO_DEEP", ArtifactPath: root, Language: "go",
	})
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	return result
}

func TestAnalyzeDoesNotReportValidatedOpenRedirect(t *testing.T) {
	result := analyzeFixture(t, "redirect.go", `package rules

import (
	"net/http"
	"strings"
)

func Fixed(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if !isSafeRedirect(next) {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	http.Redirect(w, r, next, http.StatusFound)
}

func isSafeRedirect(next string) bool {
	return strings.HasPrefix(next, "/") && !strings.HasPrefix(next, "//")
}
`)
	if matched := findingsByRule(result, "go-open-redirect"); len(matched) != 0 {
		t.Fatalf("validated redirect should not be reported: %#v", matched)
	}
}

// findingsByRule 取正向判定的 finding（污点规则 PROVEN、模式规则 CANDIDATE）；
// 真否定（NOT_REACHABLE/SANITIZED）由后端 evidence-only 闸门过滤，这里视为未检出。
func findingsByRule(result *model.AnalysisResult, ruleCode string) []model.UnifiedFinding {
	matched := make([]model.UnifiedFinding, 0)
	for _, finding := range result.Findings {
		if finding.RuleCode != ruleCode {
			continue
		}
		if finding.ProofStatus == "NOT_REACHABLE" || finding.ProofStatus == "SANITIZED" {
			continue
		}
		matched = append(matched, finding)
	}
	return matched
}

func TestAnalyzeDetectsShellCommandInjectionCommandString(t *testing.T) {
	result := analyzeFixture(t, "cmd.go", `package rules

import (
	"fmt"
	"net/http"
	"os/exec"
)

func Vulnerable(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	cmd := exec.Command("sh", "-c", "ping -c 1 "+host)
	out, _ := cmd.CombinedOutput()
	_, _ = fmt.Fprintln(w, out)
}

func Fixed(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	cmd := exec.Command("ping", "-c", "1", host)
	out, _ := cmd.CombinedOutput()
	_, _ = fmt.Fprintln(w, out)
}
`)
	vulnerable := findingsByRule(result, "go-command-injection")
	if len(vulnerable) != 1 {
		t.Fatalf("go-command-injection findings = %#v, all = %#v", vulnerable, result.Findings)
	}
	if vulnerable[0].MethodName != "Vulnerable" {
		t.Fatalf("expected finding in Vulnerable, got %#v", vulnerable[0])
	}
}

func TestAnalyzeDetectsReflectedXssFmtFprintf(t *testing.T) {
	result := analyzeFixture(t, "xss.go", `package rules

import (
	"fmt"
	"html"
	"net/http"
)

func Vulnerable(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	_, _ = fmt.Fprintf(w, "<h1>Hello, %s</h1>", name)
}

func Fixed(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	_, _ = fmt.Fprintf(w, "<h1>Hello, %s</h1>", html.EscapeString(name))
}
`)
	matched := findingsByRule(result, "go-xss")
	if len(matched) != 1 {
		t.Fatalf("go-xss findings = %#v, all = %#v", matched, result.Findings)
	}
	if matched[0].MethodName != "Vulnerable" {
		t.Fatalf("expected XSS finding in Vulnerable only, got %#v", matched)
	}
}

func TestAnalyzeDetectsOpenRedirect(t *testing.T) {
	result := analyzeFixture(t, "redirect.go", `package rules

import "net/http"

func Vulnerable(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	http.Redirect(w, r, next, http.StatusFound)
}
`)
	matched := findingsByRule(result, "go-open-redirect")
	if len(matched) != 1 {
		t.Fatalf("go-open-redirect findings = %#v, all = %#v", matched, result.Findings)
	}
	if matched[0].ProofStatus != "PROVEN" {
		t.Fatalf("expected PROVEN open redirect, got %#v", matched[0])
	}
}

func TestAnalyzeDetectsUnsafePointerUsage(t *testing.T) {
	result := analyzeFixture(t, "unsafe.go", `package rules

import "unsafe"

func bytesToString(b []byte) string {
	return unsafe.String(unsafe.SliceData(b), len(b))
}

func stringToBytes(s string) []byte {
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

func safeCopy(s string) []byte {
	return []byte(s)
}
`)
	matched := findingsByRule(result, "go-unsafe-usage")
	// 同行同规则去重：一行内的嵌套 unsafe 调用（unsafe.String(unsafe.SliceData(b), ...)）
	// 属于同一逻辑问题，按 (规则, 函数, 行) 只保留一条 finding（替代 GO-010 的
	// 按列独立定位——列级拆分会在同一行产出重复噪音）。
	if len(matched) != 2 {
		t.Fatalf("go-unsafe-usage findings = %#v, all = %#v", matched, result.Findings)
	}
	for _, finding := range matched {
		if finding.MethodName == "safeCopy" {
			t.Fatalf("safeCopy should not be flagged: %#v", finding)
		}
		if finding.DegradationReason != "HEURISTIC" {
			t.Fatalf("unsafe textual match should be marked HEURISTIC: %#v", finding)
		}
	}
}

func TestAnalyzeDetectsRaceConditionOnPackageVar(t *testing.T) {
	result := analyzeFixture(t, "race.go", `package rules

import (
	"fmt"
	"net/http"
	"sync"
	"time"
)

var balance int

var mu sync.Mutex

func Vulnerable(w http.ResponseWriter, r *http.Request) {
	current := balance
	time.Sleep(time.Millisecond)
	balance = current - 1
	_, _ = fmt.Fprintln(w, balance)
}

func Fixed(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	defer mu.Unlock()
	current := balance
	time.Sleep(time.Millisecond)
	balance = current - 1
	_, _ = fmt.Fprintln(w, balance)
}
`)
	matched := findingsByRule(result, "go-race-condition")
	if len(matched) != 1 {
		t.Fatalf("go-race-condition findings = %#v, all = %#v", matched, result.Findings)
	}
	if matched[0].MethodName != "Vulnerable" {
		t.Fatalf("expected race finding in Vulnerable only, got %#v", matched)
	}
}

func TestAnalyzeDetectsGoroutineLeakBareReceive(t *testing.T) {
	result := analyzeFixture(t, "leak.go", `package rules

import (
	"context"
	"net/http"
)

func Vulnerable(w http.ResponseWriter, r *http.Request) {
	ch := make(chan struct{})
	go func() {
		<-ch
	}()
}

func Fixed(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan struct{})
	go func() {
		select {
		case <-ch:
		case <-ctx.Done():
		}
	}()
}
`)
	matched := findingsByRule(result, "go-goroutine-leak")
	if len(matched) != 1 {
		t.Fatalf("go-goroutine-leak findings = %#v, all = %#v", matched, result.Findings)
	}
	if matched[0].MethodName != "Vulnerable" {
		t.Fatalf("expected leak finding in Vulnerable only, got %#v", matched)
	}
}
