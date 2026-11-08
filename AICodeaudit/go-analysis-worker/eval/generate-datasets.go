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

// 源形态（HTTP 入口形态）：标准 query/表单值/Gin + TODO-204/G4 echo/beego（受限类目）
var sources = []struct {
	id       string
	get      string
	scaffold string // nethttp | gin | echo | beego
}{
	{"qget", `userInput := r.URL.Query().Get("id")`, "nethttp"},
	{"form", `userInput := r.PostFormValue("id")`, "nethttp"},
	{"gin", `userInput := c.Query("id")`, "gin"},
	{"cookie", `ck, _ := r.Cookie("id")\n\tuserInput := ck.Value`, "nethttp"},
	// TODO-204/G4：echo（c.QueryParam）/ beego（ctx.Input.Query / ctx.GetString）——
	// TODO-187 已补指示器但无回归 fixture；受限类目 ECHO_BEEGO_CATS（sqli/cmdi）
	{"echo", `userInput := c.QueryParam("id")`, "echo"},
	{"beego", `userInput := ctx.Input.Query("id")`, "beego"},
	{"beegostr", `userInput := ctx.GetString("id")`, "beego"},
}

// G4 受限类目：echo/beego 源只在这两个类目产样（指示器覆盖验证为主，不铺全矩阵）
var echoBeeboCats = map[string]bool{"sqli": true, "cmdi": true}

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

// ---- 暂缓形态靶点（TODO-202，方案 §3.3：语料先行解冻——只落靶点不动引擎）----
// 四形态（WebSocket/GraphQL/gRPC/context 透传）当前引擎零覆盖：ReadMessage/p.Args/req 字段/
// ctx.Value 均不在源指示器表（签名兜底只升档已有源不播种），预期全 fn（"有靶点没引擎"如实
// 落档）；pb 假导入无碍（worker 是 AST 启发式，不编译）。引擎覆盖归 P4 解冻批。
type pendingTarget struct {
	id   string
	vuln bool
	code string
}

type pendingCategory struct {
	cat     string
	expect  string
	samples []pendingTarget
}

var pendingCategories = []pendingCategory{
	{cat: "websocket", expect: "WebSocket 消息源 → sink（暂缓形态靶点：gorilla ReadMessage/ReadJSON）",
		samples: []pendingTarget{
			{"ws-readmsg-vuln", true, `package handler

// 生成样本 go-generate-datasets@v1|websocket/ws-readmsg-vuln|vulnerable

import (
	"database/sql"
	"net/http"

	"github.com/gorilla/websocket"
)

var db *sql.DB

var upgrader = websocket.Upgrader{}

func Handler(w http.ResponseWriter, r *http.Request) {
	conn, _ := upgrader.Upgrade(w, r, nil)
	_, msg, _ := conn.ReadMessage()
	db.Query("SELECT * FROM users WHERE name='" + string(msg) + "'")
	_ = conn.Close()
}
`},
			{"ws-readjson-vuln", true, `package handler

// 生成样本 go-generate-datasets@v1|websocket/ws-readjson-vuln|vulnerable

import (
	"database/sql"
	"net/http"

	"github.com/gorilla/websocket"
)

var db *sql.DB

var upgrader = websocket.Upgrader{}

func Handler(w http.ResponseWriter, r *http.Request) {
	conn, _ := upgrader.Upgrade(w, r, nil)
	var data map[string]interface{}
	_ = conn.ReadJSON(&data)
	name, _ := data["name"].(string)
	db.Query("SELECT * FROM users WHERE name='" + name + "'")
	_ = conn.Close()
}
`},
			{"ws-safe-param", false, `package handler

// 生成样本 go-generate-datasets@v1|websocket/ws-safe-param|safe

import (
	"database/sql"
	"net/http"

	"github.com/gorilla/websocket"
)

var db *sql.DB

var upgrader = websocket.Upgrader{}

func Handler(w http.ResponseWriter, r *http.Request) {
	conn, _ := upgrader.Upgrade(w, r, nil)
	_, msg, _ := conn.ReadMessage()
	db.Query("SELECT * FROM users WHERE name=?", string(msg))
	_ = conn.Close()
}
`},
			{"ws-safe-const", false, `package handler

// 生成样本 go-generate-datasets@v1|websocket/ws-safe-const|safe

import (
	"database/sql"
	"net/http"

	"github.com/gorilla/websocket"
)

var db *sql.DB

var upgrader = websocket.Upgrader{}

func Handler(w http.ResponseWriter, r *http.Request) {
	conn, _ := upgrader.Upgrade(w, r, nil)
	_, _, _ = conn.ReadMessage()
	db.Query("SELECT * FROM users WHERE name='known'")
	_ = conn.Close()
}
`},
		}},
	{cat: "graphql", expect: "GraphQL resolver 参数源 → sink（暂缓形态靶点：graphql-go / gqlgen）",
		samples: []pendingTarget{
			{"gql-resolve-vuln", true, `package handler

// 生成样本 go-generate-datasets@v1|graphql/gql-resolve-vuln|vulnerable

import (
	"database/sql"

	"github.com/graphql-go/graphql"
)

var db *sql.DB

var resolveUser = func(p graphql.ResolveParams) (interface{}, error) {
	name, _ := p.Args["name"].(string)
	db.Query("SELECT * FROM users WHERE name='" + name + "'")
	return "ok", nil
}
`},
			{"gqlgen-resolver-vuln", true, `package handler

// 生成样本 go-generate-datasets@v1|graphql/gqlgen-resolver-vuln|vulnerable

import (
	"context"
	"database/sql"
)

var db *sql.DB

type User struct{ ID string }

type queryResolver struct{}

func (r *queryResolver) User(ctx context.Context, name string) (*User, error) {
	db.Query("SELECT * FROM users WHERE name='" + name + "'")
	return nil, nil
}
`},
			{"gql-safe-param", false, `package handler

// 生成样本 go-generate-datasets@v1|graphql/gql-safe-param|safe

import (
	"database/sql"

	"github.com/graphql-go/graphql"
)

var db *sql.DB

var resolveUser = func(p graphql.ResolveParams) (interface{}, error) {
	name, _ := p.Args["name"].(string)
	db.Query("SELECT * FROM users WHERE name=?", name)
	return "ok", nil
}
`},
			{"gqlgen-safe-param", false, `package handler

// 生成样本 go-generate-datasets@v1|graphql/gqlgen-safe-param|safe

import (
	"context"
	"database/sql"
)

var db *sql.DB

type User struct{ ID string }

type queryResolver struct{}

func (r *queryResolver) User(ctx context.Context, name string) (*User, error) {
	db.Query("SELECT * FROM users WHERE name=?", name)
	return nil, nil
}
`},
		}},
	{cat: "grpc", expect: "gRPC handler 请求源 → sink（暂缓形态靶点：unary / stream servicer）",
		samples: []pendingTarget{
			{"grpc-unary-vuln", true, `package handler

// 生成样本 go-generate-datasets@v1|grpc/grpc-unary-vuln|vulnerable

import (
	"context"
	"database/sql"

	pb "example.com/gen"
)

var db *sql.DB

type ItemServer struct {
	pb.UnimplementedItemServer
}

func (s *ItemServer) GetItem(ctx context.Context, req *pb.GetItemRequest) (*pb.ItemReply, error) {
	db.Query("SELECT * FROM items WHERE id='" + req.ItemId + "'")
	return &pb.ItemReply{}, nil
}
`},
			{"grpc-stream-vuln", true, `package handler

// 生成样本 go-generate-datasets@v1|grpc/grpc-stream-vuln|vulnerable

import (
	"database/sql"

	pb "example.com/gen"
)

var db *sql.DB

type ChatServer struct {
	pb.UnimplementedChatServer
}

func (s *ChatServer) Chat(stream pb.Chat_ChatServer) error {
	in, err := stream.Recv()
	if err != nil {
		return err
	}
	db.Query("SELECT * FROM msgs WHERE body='" + in.Body + "'")
	return nil
}
`},
			{"grpc-safe-param", false, `package handler

// 生成样本 go-generate-datasets@v1|grpc/grpc-safe-param|safe

import (
	"context"
	"database/sql"

	pb "example.com/gen"
)

var db *sql.DB

type ItemServer struct {
	pb.UnimplementedItemServer
}

func (s *ItemServer) GetItem(ctx context.Context, req *pb.GetItemRequest) (*pb.ItemReply, error) {
	db.Query("SELECT * FROM items WHERE id=?", req.ItemId)
	return &pb.ItemReply{}, nil
}
`},
			{"grpc-stream-safe-param", false, `package handler

// 生成样本 go-generate-datasets@v1|grpc/grpc-stream-safe-param|safe

import (
	"database/sql"

	pb "example.com/gen"
)

var db *sql.DB

type ChatServer struct {
	pb.UnimplementedChatServer
}

func (s *ChatServer) Chat(stream pb.Chat_ChatServer) error {
	in, err := stream.Recv()
	if err != nil {
		return err
	}
	db.Query("SELECT * FROM msgs WHERE body=?", in.Body)
	return nil
}
`},
		}},
	{cat: "ctx-transfer", expect: "context 值透传源 → sink（暂缓形态靶点：middleware 注入 / 跨函数消费）",
		samples: []pendingTarget{
			{"ctx-mw-vuln", true, `package handler

// 生成样本 go-generate-datasets@v1|ctx-transfer/ctx-mw-vuln|vulnerable

import (
	"context"
	"database/sql"
	"net/http"
)

var db *sql.DB

func authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("X-Token")
		ctx := context.WithValue(r.Context(), "userToken", token)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func Handler(w http.ResponseWriter, r *http.Request) {
	token, _ := r.Context().Value("userToken").(string)
	db.Query("SELECT * FROM sessions WHERE token='" + token + "'")
}
`},
			{"ctx-helper-vuln", true, `package handler

// 生成样本 go-generate-datasets@v1|ctx-transfer/ctx-helper-vuln|vulnerable

import (
	"context"
	"database/sql"
	"net/http"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("userID").(string)
	renderUser(r.Context(), user)
}

func renderUser(ctx context.Context, user string) {
	db.Query("SELECT * FROM users WHERE id='" + user + "'")
}
`},
			{"ctx-safe-param", false, `package handler

// 生成样本 go-generate-datasets@v1|ctx-transfer/ctx-safe-param|safe

import (
	"context"
	"database/sql"
	"net/http"
)

var db *sql.DB

func authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("X-Token")
		ctx := context.WithValue(r.Context(), "userToken", token)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func Handler(w http.ResponseWriter, r *http.Request) {
	token, _ := r.Context().Value("userToken").(string)
	db.Query("SELECT * FROM sessions WHERE token=?", token)
}
`},
			{"ctx-helper-safe-param", false, `package handler

// 生成样本 go-generate-datasets@v1|ctx-transfer/ctx-helper-safe-param|safe

import (
	"context"
	"database/sql"
	"net/http"
)

var db *sql.DB

func Handler(w http.ResponseWriter, r *http.Request) {
	user := r.Context().Value("userID").(string)
	renderUser(r.Context(), user)
}

func renderUser(ctx context.Context, user string) {
	db.Query("SELECT * FROM users WHERE id=?", user)
}
`},
		}},
}

func buildCode(catName, sub string, srcIdx int, sink sinkForm, vuln bool) string {
	s := sources[srcIdx]
	var b strings.Builder
	b.WriteString("package handler\n\n")
	b.WriteString(fmt.Sprintf("// 生成样本 go-generate-datasets@v1｜%s/%s｜%s\n\n", catName, sub, boolTag(vuln)))
	b.WriteString("import (\n")
	imp := map[string]bool{"net/http": true}
	switch s.scaffold {
	case "gin":
		imp["github.com/gin-gonic/gin"] = true
	case "echo":
		imp["github.com/labstack/echo/v4"] = true
	case "beego":
		imp["github.com/beego/beego/v2/server/web"] = true
		imp["github.com/beego/beego/v2/context"] = true
	}
	if strings.Contains(sink.snippet, "db.") || strings.Contains(sink.snippet, "sql.") {
		imp["database/sql"] = true
	}
	for _, i := range sink.imports {
		imp[i] = true
	}
	for _, i := range []string{"database/sql", "embed", "github.com/beego/beego/v2/context",
		"github.com/beego/beego/v2/server/web", "github.com/gin-gonic/gin", "github.com/labstack/echo/v4",
		"html", "io", "net/http", "os", "os/exec", "regexp", "fmt"} {
		if !imp[i] {
			continue
		}
		if i == "embed" {
			b.WriteString("\t_ \"embed\"\n") // embed 空导入保持 import 块合法性（部分样本仅 net/http）
		} else {
			b.WriteString("\t\"" + i + "\"\n")
		}
	}
	b.WriteString(")\n\n")
	decl := strings.ReplaceAll(s.get, `\n\t`, "\n\t")
	switch s.scaffold {
	case "gin":
		b.WriteString("var db *sql.DB\n\nfunc Handler(c *gin.Context) {\n\t" + decl + "\n")
	case "echo": // TODO-204/G4：echo 骨架（c.QueryParam 指示器 TODO-187）；error 返回值须 return nil
		b.WriteString("var db *sql.DB\n\nfunc Handler(c echo.Context) error {\n\t" + decl + "\n")
	case "beego": // TODO-204/G4：beego 骨架（ctx.Input.Query/ctx.GetString 指示器）
		b.WriteString("var db *sql.DB\n\nfunc Handler(ctx *context.Context) {\n\t" + decl + "\n")
	default:
		b.WriteString("var db *sql.DB\n\nfunc Handler(w http.ResponseWriter, r *http.Request) {\n\t" + decl + "\n")
	}
	b.WriteString("\t" + sink.snippet + "\n")
	if s.scaffold == "echo" {
		b.WriteString("\treturn nil\n") // echo handler error 返回值
	}
	b.WriteString("}\n")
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
				src := sources[si]
				if (src.scaffold == "echo" || src.scaffold == "beego") && !echoBeeboCats[cat.cat] {
					continue // G4 受限类目：echo/beego 只在 sqli/cmdi 产样
				}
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
	// 暂缓形态靶点（TODO-202）：countsTowardMetrics=false——Runner 落 pendingCategories 不进主指标
	pendingTotal := 0
	for _, pc := range pendingCategories {
		for _, s := range pc.samples {
			id := pc.cat + "-" + s.id
			write(outDir, id, s.code, label{SampleID: id, CountsTowardMetrics: false, Category: pc.cat,
				Vulnerable: s.vuln, ExpectedFinding: pc.expect, GeneratedBy: "go-generate-datasets@v1"})
			pendingTotal++
		}
	}
	fmt.Printf("generated %d samples -> %s/ (pending targets: %d)\n", total, outDir, pendingTotal)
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
