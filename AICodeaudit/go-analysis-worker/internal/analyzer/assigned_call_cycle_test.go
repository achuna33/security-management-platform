package analyzer

import (
	"context"
	"testing"

	"com.codeaudit/go-analysis-worker/internal/model"
)

// 回归：局部名遮蔽包级变量的 `db := db.Exec(...)`（自引用）与包级变量互引
// `a = b.Next(...)` / `b = a.Next(...)` 曾使
// typeOfAssignedCall→resolveCall→resolveMethodCall→typeOfAssignedCall 无限递归，
// goroutine 栈突破 1GB 上限后 fatal error（不可 recover）直接拖垮 worker 进程。
// varTypeInFlight 防护生效时两形态都应终止并保持 unresolved；
// 构造函数推断（svc := NewSvc()）不应受防护影响。
func TestAnalyzeTerminatesOnAssignedCallRecursionCycle(t *testing.T) {
	root := t.TempDir()
	writeGoFile(t, root, "go.mod", "module example.com/audit\n\ngo 1.22\n")
	writeGoFile(t, root, "cycle.go", `package audit

type Client struct{ Query string }

func (c *Client) Exec(q string) *Client { return c }

type Node struct{ Value string }

func (n *Node) Next(v string) *Node { return n }

type Svc struct{}

func NewSvc() *Svc { return &Svc{} }

func (s *Svc) Run(q string) {}

var db *Client
var a *Node
var b *Node

func SelfShadow(q string) {
	db := db.Exec(q)
	_ = db
}

func Mutual(v string) {
	a = b.Next(v)
	b = a.Next(v)
}

func Positive(q string) {
	svc := NewSvc()
	svc.Run(q)
}
`)

	result, err := New().Analyze(context.Background(), model.AnalysisRequest{
		AnalysisRunID:    "cycle-regression",
		Engine:           "GO_DEEP",
		ArtifactPath:     root,
		Language:         "go",
		ModelPackVersion: "test-pack",
	})
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}
	if result.Completeness != "COMPLETE" {
		t.Fatalf("Completeness = %q, warnings = %#v", result.Completeness, result.Warnings)
	}
	edges := result.CallGraph["edges"].([]model.GraphEdge)
	if !hasResolvedEdge(edges) {
		t.Fatalf("防护不应破坏正常解析，期望至少一条 resolved 边: %#v", edges)
	}
}
