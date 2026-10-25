//go:build ignore

// Go 引擎基准语料生成器（TODO-162 多语言专属基准 · P3，docs/多语言引擎基准设计.md §3.4）。
//
// 用法：cd go-analysis-worker/eval && go run generate-datasets.go
// 产出：datasets/<sample-id>/code.go + label.json（确定性枚举生成——序即种子，可复现）
//
// 规则面对齐：类目与 internal/analyzer/catalog/go-sink-catalog.json 一一对应；
// safe 对照采用目录参数位语义的结构性安全（参数化查询 / argv 形态 / 常量），
// 不依赖净化器建模（sanitizer catalog 为空——预测表如实声明该边界）。
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type label struct {
	SampleID            string `json:"sampleId"`
	CountsTowardMetrics bool   `json:"countsTowardMetrics"`
	Category            string `json:"category"`
	Vulnerable          bool   `json:"vulnerable"`
	ExpectedFinding     string `json:"expectedFinding"`
	GeneratedBy         string `json:"generatedBy"`
}

// 源形态（3 种 HTTP 入口形态）：标准 query、表单值、Gin
var sources = []struct {
	id  string
	get string
	gin bool
}{
	{"qget", `userInput := r.URL.Query().Get("id")`, false},
	{"form", `userInput := r.PostFormValue("id")`, false},
	{"gin", `userInput := c.Query("id")`, true},
	{"cookie", `ck, _ := r.Cookie("id")\n\tuserInput := ck.Value`, false},
}

type sinkForm struct {
	snippet string // 直接引用 userInput 字面量
	imports []string
}

type category struct {
	cat    string
	vuln   []sinkForm
	safe   []sinkForm
	expect string
}

func needsHTTP(sink sinkForm) bool { return !strings.Contains(sink.snippet, "参数形态") }

var categories = []category{
	{cat: "sqli", expect: "db.Query/Exec 污点拼接（.query/.exec/.queryrow/.querycontext args[0]）",
		vuln: []sinkForm{
			{`db.Query("SELECT * FROM users WHERE id='" + userInput + "'")`, nil},
			{`db.Exec("UPDATE users SET name='" + userInput + "' WHERE 1=1")`, nil},
			{`db.QueryRow("SELECT secret FROM t WHERE k='" + userInput + "'")`, nil},
			{`db.QueryContext(r.Context(), "SELECT * FROM t WHERE id='" + userInput + "'")`, nil},
		},
		safe: []sinkForm{
			{`db.Query("SELECT * FROM users WHERE id=?", userInput)`, nil},
			{`db.Exec("UPDATE users SET name=? WHERE id=?", userInput, 7)`, nil},
		}},
	{cat: "cmdi", expect: "exec.Command 污点参数（exec.command args[0,2]）",
		vuln: []sinkForm{
			{`exec.Command("sh", "-c", "echo "+userInput).Run()`, []string{"os/exec"}},
			{`exec.CommandContext(r.Context(), "sh", "-c", userInput).Run()`, []string{"os/exec"}},
			{`exec.Command(userInput).Run()`, []string{"os/exec"}},
		},
		safe: []sinkForm{
			{`exec.Command("ls", userInput).Run()`, []string{"os/exec"}},
			{`exec.CommandContext(r.Context(), "git", userInput).Run()`, []string{"os/exec"}},
		}},
	{cat: "ssrf", expect: "用户控 URL 出站（http.get/newrequest args[0/1]）",
		vuln: []sinkForm{
			{`resp, _ := http.Get(userInput); defer resp.Body.Close()`, nil},
			{`_, _ = http.Post(userInput, "text/plain", nil)`, nil},
			{`req, _ := http.NewRequest("GET", userInput, nil); _ = req`, nil},
		},
		safe: []sinkForm{
			{`resp, _ := http.Get("https://api.internal.example.com/v1"); defer resp.Body.Close()`, nil},
			{`_, _ = http.Post("https://static.example.com/upload", "text/plain", nil)`, nil},
		}},
	{cat: "xss", expect: "未转义污点直出（fmt.fprintf/fprintln/fprint args[1,2]）",
		vuln: []sinkForm{
			{`fmt.Fprintf(w, "<p>"+userInput+"</p>")`, []string{"fmt"}},
			{`fmt.Fprintln(w, userInput)`, []string{"fmt"}},
			{`fmt.Fprint(w, userInput)`, []string{"fmt"}},
		},
		safe: []sinkForm{
			{`fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(userInput))`, []string{"fmt", "html"}},
			{`_, _ = io.WriteString(w, "done")`, []string{"io"}},
		}},
	{cat: "pathtraver", expect: "污点拼接文件路径（os.open/readfile/servefile args[0]）",
		vuln: []sinkForm{
			{`f, _ := os.Open("/data/" + userInput); defer f.Close()`, []string{"os"}},
			{`_, _ = os.ReadFile("/data/" + userInput)`, []string{"os"}},
			{`http.ServeFile(w, r, "/files/"+userInput)`, nil},
		},
		safe: []sinkForm{
			{`f, _ := os.Open("/data/static/known.txt"); defer f.Close()`, []string{"os"}},
			{`_, _ = os.ReadFile("/data/static/" + "known.txt")`, []string{"os"}},
		}},
	{cat: "regexp-injection", expect: "用户控正则（.mustcompile args[0]）",
		vuln: []sinkForm{
			{`re := regexp.MustCompile(userInput); _ = re.MatchString("x")`, []string{"regexp"}},
			{`re2, _ := regexp.Compile(userInput)`, []string{"regexp"}},
		}},
	{cat: "arbitrary-write", expect: "污点拼接写路径（os.writefile/create args[0]）",
		vuln: []sinkForm{
			{`_ = os.WriteFile("/tmp/out-"+userInput, []byte("x"), 0644)`, []string{"os"}},
			{`f2, _ := os.Create("/tmp/" + userInput); defer f2.Close()`, []string{"os"}},
		},
		safe: []sinkForm{
			{`_ = os.WriteFile("/tmp/fixed.bin", []byte("x"), 0644)`, []string{"os"}},
		}},
}

func buildCode(catName, sub string, srcIdx int, sink sinkForm, vuln bool) string {
	s := sources[srcIdx]
	var b strings.Builder
	b.WriteString("package handler\n\n")
	b.WriteString(fmt.Sprintf("// 生成样本 go-generate-datasets@v1｜%s/%s｜%s\n\n", catName, sub, boolTag(vuln)))
	b.WriteString("import (\n")
	imp := map[string]bool{"net/http": true}
	if s.gin {
		imp["github.com/gin-gonic/gin"] = true
	}
	if strings.Contains(sink.snippet, "db.") || strings.Contains(sink.snippet, "sql.") {
		imp["database/sql"] = true
	}
	for _, i := range sink.imports {
		imp[i] = true
	}
	for _, i := range []string{"database/sql", "github.com/gin-gonic/gin", "html", "io", "net/http", "os", "os/exec", "regexp", "fmt"} {
		if imp[i] {
			b.WriteString("\t\"" + i + "\"\n")
		}
	}
	b.WriteString("\t_ \"embed\"\n)\n\n") // embed 空导入保持 import 块合法性（部分样本仅 net/http）
	if s.gin {
		b.WriteString("var db *sql.DB\n\nfunc Handler(c *gin.Context) {\n\t" + strings.ReplaceAll(s.get, `\n\t`, "\n\t") + "\n")
	} else {
		b.WriteString("var db *sql.DB\n\nfunc Handler(w http.ResponseWriter, r *http.Request) {\n\t" + strings.ReplaceAll(s.get, `\n\t`, "\n\t") + "\n")
	}
	b.WriteString("\t" + sink.snippet + "\n}\n")
	return b.String()
}

func boolTag(v bool) string {
	if v {
		return "vulnerable"
	}
	return "safe"
}

func main() {
	outDir := "datasets"
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		panic(err)
	}
	total := 0
	for _, cat := range categories {
		for vi, sink := range cat.vuln {
			for si := range sources {
				id := fmt.Sprintf("%s-v%02d-s%d", cat.cat, vi+1, si)
				write(outDir, id, buildCode(cat.cat, fmt.Sprintf("vuln%d/src%d", vi+1, si), si, sink, true),
					label{SampleID: id, CountsTowardMetrics: true, Category: cat.cat,
						Vulnerable: true, ExpectedFinding: cat.expect, GeneratedBy: "go-generate-datasets@v1"})
				total++
			}
		}
		for si2, sink := range cat.safe {
			id := fmt.Sprintf("%s-safe%02d", cat.cat, si2+1)
			write(outDir, id, buildCode(cat.cat, fmt.Sprintf("safe%d", si2+1), 0, sink, false),
				label{SampleID: id, CountsTowardMetrics: true, Category: cat.cat,
					Vulnerable: false, GeneratedBy: "go-generate-datasets@v1"})
			total++
		}
	}
	fmt.Printf("generated %d samples -> %s/\n", total, outDir)
}

func write(dir, id, code string, l label) {
	d := filepath.Join(dir, id)
	if err := os.MkdirAll(d, 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(d, "code.go"), []byte(code), 0o644); err != nil {
		panic(err)
	}
	b, _ := json.MarshalIndent(l, "", "  ")
	if err := os.WriteFile(filepath.Join(d, "label.json"), append(b, '\n'), 0o644); err != nil {
		panic(err)
	}
}
