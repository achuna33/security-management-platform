package analyzer

import (
	"strings"
	"testing"

	"com.codeaudit/go-analysis-worker/internal/model"
)

// 缺陷8a回归：路由注册识别 + routes facts。
// 输出形态与 Node/Python worker 对齐：{method, path, handlerLogicalId}（附
// framework/file/line），落在结果 callGraph 的 "routes" 键（新增键）。

func routesOf(result *model.AnalysisResult) []map[string]any {
	routes, _ := result.CallGraph["routes"].([]map[string]any)
	return routes
}

func findRoute(routes []map[string]any, path string) map[string]any {
	for _, route := range routes {
		if route["path"] == path {
			return route
		}
	}
	return nil
}

// 正例：http.HandleFunc 两种 handler 形态（包级函数名 + 闭包字面量）。
func TestRouteFactsFromStdlibHandleFunc(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

func healthHandler(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte("ok"))
}

func setup(db *sql.DB) {
	http.HandleFunc("/health", healthHandler)
	http.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.FormValue("q")))
	})
}
`,
	}, nil)
	routes := routesOf(result)
	if len(routes) != 2 {
		t.Fatalf("expected 2 route facts: %#v", routes)
	}
	health := findRoute(routes, "/health")
	if health == nil || health["method"] != "ANY" || health["framework"] != "net_http" {
		t.Fatalf("unexpected /health fact: %#v", health)
	}
	if id, _ := health["handlerLogicalId"].(string); !strings.Contains(id, "healthHandler") {
		t.Fatalf("named handler must resolve to its logicalId: %#v", health)
	}
	echo := findRoute(routes, "/echo")
	if echo == nil {
		t.Fatalf("missing /echo fact: %#v", routes)
	}
	if id, _ := echo["handlerLogicalId"].(string); !strings.Contains(id, "$closure") {
		t.Fatalf("closure handler must resolve to the synthetic closure id: %#v", echo)
	}
}

// 正例：(*http.ServeMux).HandleFunc + 方法值（obj.Method）handler。
// 注：http.Handle("/", mux) 的 handler 是 ServeMux 值（非项目函数），无法给出
// handlerLogicalId，按口径不入 inventory（只收可解析 handler 的注册）。
func TestRouteFactsFromServeMuxAndMethodValue(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"net/http"
)

type usersAPI struct{}

func (usersAPI) list(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte("users"))
}

func rootHandler(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte("root"))
}

func setup() {
	mux := http.NewServeMux()
	api := &usersAPI{}
	mux.HandleFunc("/users", api.list)
	http.Handle("/", http.HandlerFunc(rootHandler))
}
`,
	}, nil)
	routes := routesOf(result)
	users := findRoute(routes, "/users")
	if users == nil {
		t.Fatalf("missing /users fact: %#v", routes)
	}
	if id, _ := users["handlerLogicalId"].(string); !strings.Contains(id, "usersAPI.list") {
		t.Fatalf("method-value handler must resolve to the method logicalId: %#v", users)
	}
	root := findRoute(routes, "/")
	if root == nil {
		t.Fatalf("http.Handle with wrapped handler must produce a route: %#v", routes)
	}
	if id, _ := root["handlerLogicalId"].(string); !strings.Contains(id, "rootHandler") {
		t.Fatalf("http.HandlerFunc(h) wrapper must resolve the inner handler: %#v", root)
	}
}

// 正例：gin 框架路由 + Group 前缀（尽力而为）。
func TestRouteFactsFromGinWithGroupPrefix(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"go.mod": "module example.com/ginapp\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.0\n",
		"app.go": `package app

import (
	"github.com/gin-gonic/gin"
	"net/http"
)

func listUsers(c *gin.Context) {
	c.JSON(http.StatusOK, c.Query("q"))
}

func setup() {
	r := gin.Default()
	api := r.Group("/api")
	v1 := api.Group("/v1")
	v1.GET("/users", listUsers)
	r.POST("/login", func(c *gin.Context) { c.String(http.StatusOK, "ok") })
}
`,
	}, nil)
	routes := routesOf(result)
	users := findRoute(routes, "/api/v1/users")
	if users == nil {
		t.Fatalf("gin group prefix must compose into the route path: %#v", routes)
	}
	if users["method"] != "GET" || users["framework"] != "gin" {
		t.Fatalf("unexpected gin route fact: %#v", users)
	}
	if id, _ := users["handlerLogicalId"].(string); !strings.Contains(id, "listUsers") {
		t.Fatalf("gin handler must resolve: %#v", users)
	}
	if login := findRoute(routes, "/login"); login == nil || login["method"] != "POST" {
		t.Fatalf("missing /login fact: %#v", routes)
	}
}

// 正例：方法表达式 T.Method 与 (*T).Method handler。
func TestRouteFactsFromMethodExpressions(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"net/http"
)

type admin struct{}

func (a *admin) dashboard(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte("admin"))
}

func setup() {
	http.HandleFunc("/admin", (*admin).dashboard)
	http.HandleFunc("/metrics", admin.dashboard)
}
`,
	}, nil)
	routes := routesOf(result)
	if len(routes) != 2 {
		t.Fatalf("method-expression handlers must both resolve: %#v", routes)
	}
	for _, route := range routes {
		if id, _ := route["handlerLogicalId"].(string); !strings.Contains(id, "admin.dashboard") {
			t.Fatalf("method expression must resolve to the method: %#v", route)
		}
	}
}

// 负例：同名方法名但非注册形态（缺路径字面量/非注册调用）不产 routes facts。
func TestNonRegistrationCallsProduceNoRoutes(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"net/http"
)

func handler(w http.ResponseWriter, r *http.Request) {
	client := &http.Client{}
	_, _ = client.Get("http://example.com")
	_ = r.FormValue("q")
}
`,
	}, nil)
	if routes := routesOf(result); len(routes) != 0 {
		t.Fatalf("plain method calls must not be mistaken for route registration: %#v", routes)
	}
}

// 注册入口的 handler 即使签名缺 http.Request 形参，也被标为入口（entryFunctions
// 放行 classifySource 的 Web 档兜底）——此处以 routes facts 的存在性回归。
func TestRegisteredHandlerCountedAsEntry(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"net/http"
)

func pingHandler(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte("pong"))
}

func setup() {
	http.HandleFunc("/ping", pingHandler)
}
`,
	}, nil)
	if routes := routesOf(result); len(routes) != 1 {
		t.Fatalf("registered handler must yield one route fact: %#v", routes)
	}
	entries := 0
	for _, node := range result.CallGraph["nodes"].([]model.GraphNode) {
		if strings.Contains(node.ID, "pingHandler") {
			entries++
		}
	}
	if entries != 1 {
		t.Fatalf("registered handler function node must exist: %#v", result.CallGraph["nodes"])
	}
}
