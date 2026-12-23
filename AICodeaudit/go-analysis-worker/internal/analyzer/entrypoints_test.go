package analyzer

import (
	"testing"

	"com.codeaudit/go-analysis-worker/internal/model"
)

// 缺陷8b回归：非 Web 入口源。
//   - gRPC servicer 方法的 request 形参（嵌入 UnimplementedXxxServer / Register 注册）；
//   - websocket 读取返回值（ReadMessage/ReadJSON）；
//   - ctx.Value(key)（r.Context().Value 与 context.Context 类型接收者两形态）；
//   - GraphQL resolver（gqlgen resolver 方法 + graphql-go ResolveParams 闭包）。
//
// 说明：rpcSourceIndicators/mqSourceIndicators/scheduledSourceIndicators 只做
// sourceKind 分档、不产源；入口源由 entryParamSources 形参种子实现。

// 正例：gRPC unary servicer 的 request 形参即污点源。
func TestGrpcServicerRequestParamIsSource(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"context"
	"database/sql"
)

var db *sql.DB

type ItemServer struct {
	UnimplementedItemServer
}

func (s *ItemServer) GetItem(ctx context.Context, req *GetItemRequest) (*ItemReply, error) {
	db.Query("SELECT * FROM items WHERE id='" + req.ItemId + "'")
	return &ItemReply{}, nil
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("grpc request param must act as a taint source: %#v", result.Findings)
	}
	if len(findings[0].Evidence) == 0 || findings[0].Evidence[0].Attributes["sourceKind"] != "RPC" {
		t.Fatalf("grpc source should carry sourceKind=RPC: %#v", findings[0].Evidence)
	}
}

// 正例：Register 注册形态的 servicer（无 Unimplemented 嵌入）同样识别。
func TestGrpcRegisteredServierRequestParamIsSource(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"context"
	"database/sql"
)

var db *sql.DB

type OrderServer struct{}

func (s *OrderServer) List(ctx context.Context, req *ListRequest) error {
	db.Exec("SELECT * FROM orders WHERE id='" + req.Id + "'")
	return nil
}

func setup(s *grpcServer) {
	RegisterOrderServer(s, &OrderServer{})
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("registered servicer request param must act as a source: %#v", result.Findings)
	}
}

// 正例：gRPC stream servicer 的 stream 形参经 Recv() 透传污点。
func TestGrpcStreamRecvCarriesTaint(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
)

var db *sql.DB

type ChatServer struct {
	UnimplementedChatServer
}

func (s *ChatServer) Chat(stream ChatStream) error {
	in, err := stream.Recv()
	if err != nil {
		return err
	}
	db.Query("SELECT * FROM msgs WHERE body='" + in.Body + "'")
	return nil
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("stream servicer param must carry taint via receiver passthrough: %#v", result.Findings)
	}
}

// 正例：websocket ReadMessage 返回值是污点源。
func TestWebsocketReadMessageIsSource(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func handler(w http.ResponseWriter, r *http.Request) {
	conn, _ := upgrader.Upgrade(w, r, nil)
	_, msg, _ := conn.ReadMessage()
	db.Query("SELECT * FROM users WHERE name='" + string(msg) + "'")
	_ = conn.Close()
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("websocket ReadMessage must be a taint source: %#v", result.Findings)
	}
}

// 正例：websocket ReadJSON 写透指针实参，断言后的字段携带污点。
func TestWebsocketReadJSONWriteThroughIsSource(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func handler(w http.ResponseWriter, r *http.Request) {
	conn, _ := upgrader.Upgrade(w, r, nil)
	var data map[string]interface{}
	_ = conn.ReadJSON(&data)
	name, _ := data["name"].(string)
	db.Query("SELECT * FROM users WHERE name='" + name + "'")
	_ = conn.Close()
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("websocket ReadJSON(&data) write-through must taint data: %#v", result.Findings)
	}
}

// 正例：r.Context().Value(key) 是污点源（请求上下文取值）。
func TestRequestContextValueIsSource(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func handler(w http.ResponseWriter, r *http.Request) {
	token, _ := r.Context().Value("userToken").(string)
	db.Query("SELECT * FROM sessions WHERE token='" + token + "'")
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("r.Context().Value must be a taint source: %#v", result.Findings)
	}
}

// 正例：context.Context 类型接收者的 ctx.Value(key)（service 层形态）。
func TestContextParamValueIsSource(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"context"
	"database/sql"
)

var db *sql.DB

func queryUser(ctx context.Context) {
	uid, _ := ctx.Value("uid").(string)
	db.Exec("SELECT * FROM users WHERE id='" + uid + "'")
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 {
		t.Fatalf("ctx.Value on a context.Context param must be a source: %#v", result.Findings)
	}
}

// 正例：gqlgen resolver 方法（接收者类型 queryResolver）的输入形参即污点源。
func TestGqlgenResolverParamsAreSources(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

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
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("gqlgen resolver input params must act as sources: %#v", result.Findings)
	}
}

// 正例：graphql-go 包级闭包 resolver（ResolveParams 形参）。
func TestGraphqlGoResolveParamsClosureIsSource(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
)

var db *sql.DB

var resolveUser = func(p ResolveParams) (interface{}, error) {
	name, _ := p.Args["name"].(string)
	db.Query("SELECT * FROM users WHERE name='" + name + "'")
	return "ok", nil
}
`,
	}, nil)
	findings := findingsOf(result, "go-sql-injection")
	if len(findings) != 1 || findings[0].ProofStatus != "PROVEN" {
		t.Fatalf("graphql-go package-level resolver closure must be analyzed with a source: %#v", result.Findings)
	}
}

// 负例：非 servicer/resolver 普通函数的同名形参不产源（防误报）。
func TestPlainFunctionParamsAreNotSources(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"context"
	"database/sql"
)

var db *sql.DB

func plainQuery(ctx context.Context, name string) {
	db.Exec("SELECT * FROM users WHERE name='" + name + "'")
}
`,
	}, nil)
	if findings := findingsOf(result, "go-sql-injection"); len(findings) != 0 {
		t.Fatalf("plain function params must not be treated as entry sources: %#v", findings)
	}
}

// 负例（安全形态）：gRPC 参数化查询不产正向 finding（污点实参在非危险参数位；
// 引擎仅产出证据级 NOT_REACHABLE 判定，由后端落库闸门控制不落漏洞行）。
func TestGrpcParameterizedQueryProducesNoFinding(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"context"
	"database/sql"
)

var db *sql.DB

type ItemServer struct {
	UnimplementedItemServer
}

func (s *ItemServer) GetItem(ctx context.Context, req *GetItemRequest) (*ItemReply, error) {
	db.Query("SELECT * FROM items WHERE id=?", req.ItemId)
	return &ItemReply{}, nil
}
`,
	}, nil)
	if positiveFindings(result) != 0 {
		t.Fatalf("parameterized grpc query must not produce a positive finding: %#v", result.Findings)
	}
}

// positiveFindings 正向判定（PROVEN/CANDIDATE/SANITIZED）finding 数；
// 否定判定（NOT_REACHABLE/INCONCLUSIVE）是证据级产物，不算漏洞报出。
func positiveFindings(result *model.AnalysisResult) int {
	count := 0
	for _, finding := range result.Findings {
		switch finding.ProofStatus {
		case "PROVEN", "CANDIDATE", "SANITIZED":
			count++
		}
	}
	return count
}
