package analyzer

import (
	"strings"
	"testing"

	"com.codeaudit/go-analysis-worker/internal/model"
)

// 多语言链证据（go.md §6 收尾）：worker 侧链路实证——net/http handler → service → db.Query
// 的跨函数链与 handler 同帧链，校验 scan-orch 侧 WorkerChainEnvelopeBuilder 的全部输入
// （findings[].chains 节点序列 / evidence TAINT_SOURCE 携 sourceKind / callGraph nodes+edges）。
func TestFixtureChainEvidenceEnvelopes(t *testing.T) {
	result := analyzeInline(t, map[string]string{
		"app.go": `package app

import (
	"database/sql"
	"net/http"
	"os/exec"
)

var pool *sql.DB

func handler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	lookup(pool, q)
}

func lookup(db *sql.DB, q string) {
	queryUser(db, q)
}

func queryUser(db *sql.DB, q string) {
	_, _ = db.Query("SELECT * FROM users WHERE name = '" + q + "'")
}

func handlerExec(w http.ResponseWriter, r *http.Request) {
	_ = exec.Command("sh", "-c", "grep "+r.URL.Query().Get("pattern"))
}
`,}, nil)

	cross := findingsOf(result, "go-sql-injection")
	if len(cross) != 1 {
		t.Fatalf("expected one sql finding, got %#v", result.Findings)
	}
	finding := cross[0]
	if finding.ProofStatus != "PROVEN" {
		t.Fatalf("handler→service→db chain should be PROVEN: %#v", finding)
	}
	// 链节点序列：源帧（handler）→ 传播帧（service.Lookup）→ sink 帧（db.QueryUser）
	chains := finding.Chains
	if len(chains) == 0 {
		t.Fatalf("finding must carry chains: %#v", finding)
	}
	nodes := chainNodesOf(chains[0])
	if len(nodes) != 3 {
		t.Fatalf("expected 3-frame chain (handler/service/db), got %#v", chains)
	}
	if !strings.Contains(nodes[0], "#handlerfunc(") {
		t.Fatalf("chain must start at the http handler frame: %#v", nodes)
	}
	if !strings.Contains(nodes[1], "#lookupfunc(") {
		t.Fatalf("chain middle frame must be lookup: %#v", nodes)
	}
	if !strings.Contains(nodes[len(nodes)-1], "#queryUserfunc(") {
		t.Fatalf("chain must end at the sink frame: %#v", nodes)
	}
	// evidence 首步 TAINT_SOURCE 携 sourceKind（scan-orch entry 映射的输入）
	if len(finding.Evidence) == 0 || finding.Evidence[0].Kind != "TAINT_SOURCE" {
		t.Fatalf("expected TAINT_SOURCE evidence head: %#v", finding.Evidence)
	}
	if sk, _ := finding.Evidence[0].Attributes["sourceKind"].(string); sk != "WEB_REQUEST" {
		t.Fatalf("expected WEB_REQUEST sourceKind, got %#v", finding.Evidence[0].Attributes)
	}

	// 同帧链：handlerExec 内 r.URL.Query → exec.Command，单节点（此前被 ChainSnapshotAdapter 丢弃）
	execFindings := findingsOf(result, "go-command-injection")
	if len(execFindings) == 0 {
		t.Fatalf("same-frame exec finding expected, got %#v", result.Findings)
	}
	sameFrame := execFindings[0]
	sameNodes := chainNodesOf(sameFrame.Chains[0])
	if len(sameNodes) != 1 || !strings.Contains(sameNodes[0], "#handlerExecfunc(") {
		t.Fatalf("same-frame chain should be single handlerExec node: %#v", sameFrame.Chains)
	}

	// workerGraph 素材：callGraph nodes/edges 齐备（边含调用点行号）
	graphNodes := result.CallGraph["nodes"].([]model.GraphNode)
	graphEdges := result.CallGraph["edges"].([]model.GraphEdge)
	if len(graphNodes) == 0 || len(graphEdges) == 0 {
		t.Fatalf("callGraph nodes/edges expected: %#v", result.CallGraph)
	}
	sawCrossEdge := false
	for _, edge := range graphEdges {
		if edge.Line > 0 && strings.Contains(edge.CalleeID, "#queryUserfunc(") {
			sawCrossEdge = true
			break
		}
	}
	if !sawCrossEdge {
		t.Fatalf("expected a call edge into queryUser with line: %#v", graphEdges)
	}
}

func chainNodesOf(chain map[string]any) []string {
	raw, ok := chain["nodes"]
	if !ok {
		return nil
	}
	list, ok := raw.([]string)
	if !ok {
		return nil
	}
	return list
}
