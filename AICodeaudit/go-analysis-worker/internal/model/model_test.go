package model

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// worker-v1 契约对拍（前案 P1 / M1）：与 backend / java-analysis-worker 共用
// AICodeaudit/contracts/worker-v1/fixtures 下的 golden 文件。
// 使用 DisallowUnknownFields 严格解码——backend 新增字段未同步本包时，此测试变红。
func fixtureDir(t *testing.T) string {
	t.Helper()
	// go test 的工作目录是本包目录：go-analysis-worker/internal/model
	dir := filepath.Join("..", "..", "..", "contracts", "worker-v1", "fixtures")
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Skipf("契约 fixtures 目录不存在（独立检出场景）: %s", dir)
	}
	return dir
}

func strictDecode(t *testing.T, name string, target any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fixtureDir(t), name))
	if err != nil {
		t.Fatalf("读取 fixture %s 失败: %v", name, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		t.Fatalf("契约漂移：%s 含本包未定义的字段（请同步 internal/model 后重试）: %v", name, err)
	}
}

func TestContractAnalysisRequestFull(t *testing.T) {
	var req AnalysisRequest
	strictDecode(t, "analysis-request.full.json", &req)
	if req.AnalysisRunID != "42:GO_DEEP:main" || req.Engine != "GO_DEEP" {
		t.Fatalf("analysisRunId/engine 不符: %+v", req)
	}
	if req.ArtifactSize != 1048576 || req.Language != "go" || req.Profile != "DEEP" {
		t.Fatalf("artifact/language/profile 不符: %+v", req)
	}
	if len(req.RuleCodes) != 2 || len(req.ChangedFiles) != 2 {
		t.Fatalf("ruleCodes/changedFiles 不符: %+v", req)
	}
	if req.ResourceLimits["timeoutSeconds"].(float64) != 900 {
		t.Fatalf("resourceLimits.timeoutSeconds 不符: %+v", req.ResourceLimits)
	}
}

func TestContractAnalysisRequestMinimal(t *testing.T) {
	var req AnalysisRequest
	strictDecode(t, "analysis-request.minimal.json", &req)
	if req.ArtifactPath != "/app/uploads/2026/demo.zip" || req.TaskID != 0 {
		t.Fatalf("minimal request 不符: %+v", req)
	}
}

func TestContractAnalysisHandle(t *testing.T) {
	var handle AnalysisHandle
	strictDecode(t, "analysis-handle.json", &handle)
	if handle.AnalysisRunID != "42:GO_DEEP:main" || handle.State != StateQueued {
		t.Fatalf("handle 不符: %+v", handle)
	}
}

func TestContractAnalysisStatusFull(t *testing.T) {
	var status AnalysisStatus
	strictDecode(t, "analysis-status.full.json", &status)
	if status.State != StateRunning || status.ProgressPercent != 50 || status.Stage != "SAST_SCAN" {
		t.Fatalf("status 不符: %+v", status)
	}
	if status.Metrics == nil || status.Metrics.CandidateFindingCount != 11 {
		t.Fatalf("status.metrics 不符: %+v", status.Metrics)
	}
	if len(status.Warnings) != 1 || status.Warnings[0].Code != "CLASSPATH_MODE_DEGRADED" {
		t.Fatalf("status.warnings 不符: %+v", status.Warnings)
	}
}

func TestContractAnalysisResultFull(t *testing.T) {
	var result AnalysisResult
	strictDecode(t, "analysis-result.full.json", &result)
	if result.State != StateCompleted || result.Engine != "GO_DEEP" || result.AnalysisLevel != "DEEP" {
		t.Fatalf("result 头部字段不符: %+v", result)
	}
	if len(result.Findings) != 2 {
		t.Fatalf("findings 数量不符: %d", len(result.Findings))
	}
	proven := result.Findings[0]
	if proven.ProofStatus != "PROVEN" || proven.Line != 28 || proven.VulnerabilityID != 1001 {
		t.Fatalf("proven finding 不符: %+v", proven)
	}
	if len(proven.Evidence) != 1 || proven.Evidence[0].Kind != "SOURCE" || proven.Evidence[0].TaintState != "TAINTED" {
		t.Fatalf("evidence 不符: %+v", proven.Evidence)
	}
	if len(proven.Chains) != 1 || proven.ScoreBreakdown["basePercent"].(float64) != 50 {
		t.Fatalf("chains/scoreBreakdown 不符: %+v / %+v", proven.Chains, proven.ScoreBreakdown)
	}
	if result.Metrics.FailedFileCount != 1 || result.Metrics.StageMetrics["artifactCount"].(float64) != 96 {
		t.Fatalf("metrics 不符: %+v", result.Metrics)
	}
	if len(result.Warnings) != 2 || len(result.LegacyRuleResults) != 1 {
		t.Fatalf("warnings/legacyRuleResults 不符: %+v / %+v", result.Warnings, result.LegacyRuleResults)
	}
}

func TestContractBusinessRelationFactsAreOptionalDeclarationCandidates(t *testing.T) {
	var result AnalysisResult
	strictDecode(t, "analysis-result.business-relations.json", &result)
	if result.BusinessRelationFacts["schemaVersion"] != "business-relation-graph/1" || result.BusinessRelationFacts["completeness"] != "PARTIAL" {
		t.Fatalf("unexpected business relation contract: %#v", result.BusinessRelationFacts)
	}
	var legacy AnalysisResult
	strictDecode(t, "analysis-result.minimal.json", &legacy)
	if legacy.BusinessRelationFacts != nil {
		t.Fatal("legacy result must not acquire relation facts")
	}
	var values AnalysisResult
	strictDecode(t, "analysis-result.business-values.json", &values)
	if values.BusinessRelationFacts["schemaVersion"] != "business-relation-graph/2" || values.BusinessRelationFacts["completeness"] != "PARTIAL" {
		t.Fatalf("unexpected value relation contract: %#v", values.BusinessRelationFacts)
	}
	var controls AnalysisResult
	strictDecode(t, "analysis-result.business-controls.json", &controls)
	if controls.BusinessRelationFacts["schemaVersion"] != "business-relation-graph/3" || controls.BusinessRelationFacts["completeness"] != "PARTIAL" {
		t.Fatalf("unexpected control relation contract: %#v", controls.BusinessRelationFacts)
	}
	var inputs AnalysisResult
	strictDecode(t, "analysis-result.business-inputs.json", &inputs)
	if inputs.BusinessRelationFacts["schemaVersion"] != "business-relation-graph/4" || inputs.BusinessRelationFacts["completeness"] != "PARTIAL" {
		t.Fatalf("unexpected input relation contract: %#v", inputs.BusinessRelationFacts)
	}
}

func TestContractGoSQLResourcesRemainIndependentSourceCandidates(t *testing.T) {
	var result AnalysisResult
	strictDecode(t, "analysis-result.go-sql-resources.json", &result)
	facts := result.BusinessRelationFacts
	if result.Engine != "GO_DEEP" || result.AnalyzerVersion != "go-deep-ast/0.4.0" || facts["schemaVersion"] != "go-sql-resource-facts/1" || facts["adapterVersion"] != "go-database-sql/1" || facts["completeness"] != "PARTIAL" {
		t.Fatalf("unexpected Go SQL contract: %#v", result)
	}
	if len(facts["operations"].([]any)) != 2 || len(facts["resources"].([]any)) != 1 {
		t.Fatalf("actual SQL candidates lost: %#v", facts)
	}
}

func TestContractNodeAuthorizationFactsRemainIndependentSourceCandidates(testingContext *testing.T) {
	var result AnalysisResult
	strictDecode(testingContext, "analysis-result.node-authorization.json", &result)
	facts := result.BusinessRelationFacts
	if result.Engine != "NODE_SAST" || facts["schemaVersion"] != "node-express-prisma-facts/1" || facts["adapterVersion"] != "node-express-prisma/1" || facts["completeness"] != "PARTIAL" {
		testingContext.Fatalf("unexpected Node authorization contract: %#v", result)
	}
	if len(facts["operations"].([]any)) != 1 || len(facts["routes"].([]any)) != 1 || len(facts["resources"].([]any)) != 1 {
		testingContext.Fatalf("actual Node candidates lost: %#v", facts)
	}
}

func TestContractNodeQueryFactsRemainIndependentSourceCandidates(testingContext *testing.T) {
	var result AnalysisResult
	strictDecode(testingContext, "analysis-result.node-query-constraints.json", &result)
	facts := result.BusinessRelationFacts
	if result.Engine != "NODE_SAST" || facts["schemaVersion"] != "node-express-prisma-facts/2" || facts["adapterVersion"] != "node-express-prisma/2" {
		testingContext.Fatalf("unexpected Node query contract: %#v", result)
	}
	query := facts["operations"].([]any)[0].(map[string]any)["queryConstraints"].(map[string]any)
	if query["schemaVersion"] != "prisma-query-constraints/1" || query["policyAndPrincipalTrust"] != "UNRESOLVED" || query["runtimeQueryEffect"] != "UNRESOLVED" {
		testingContext.Fatalf("unexpected Node query semantics: %#v", query)
	}
}

func TestContractNodeValueRelationsRemainWorkerReported(testingContext *testing.T) {
	var result AnalysisResult
	strictDecode(testingContext, "analysis-result.node-value-relations.json", &result)
	facts := result.BusinessRelationFacts
	if result.Engine != "NODE_SAST" || facts["schemaVersion"] != "node-express-prisma-facts/3" || facts["adapterVersion"] != "node-express-prisma/3" {
		testingContext.Fatalf("unexpected Node value contract: %#v", result)
	}
	graph := facts["operations"].([]any)[0].(map[string]any)["valueRelations"].(map[string]any)
	if graph["schemaVersion"] != "audit-value-relations/1" || graph["heapAndRuntimeValues"] != "UNRESOLVED" || graph["controlAndReachability"] != "UNRESOLVED" {
		testingContext.Fatalf("unexpected Node value semantics: %#v", graph)
	}
}

func TestContractPythonAuthorizationFactsRetainNativePredicates(testingContext *testing.T) {
	var result AnalysisResult
	strictDecode(testingContext, "analysis-result.python-authorization.json", &result)
	facts := result.BusinessRelationFacts
	if result.Engine != "PYTHON_SAST" || facts["schemaVersion"] != "python-fastapi-sqlalchemy-facts/1" || facts["completeness"] != "PARTIAL" {
		testingContext.Fatalf("unexpected Python authorization contract: %#v", result)
	}
	operations := facts["operations"].([]any)
	if len(operations) != 1 || len(facts["routes"].([]any)) != 1 || len(operations[0].(map[string]any)["predicates"].([]any)) != 1 {
		testingContext.Fatalf("actual Python predicates lost: %#v", facts)
	}
}

func TestContractPythonValueOriginsRetainUntrustedNativeSources(testingContext *testing.T) {
	var result AnalysisResult
	strictDecode(testingContext, "analysis-result.python-value-origins.json", &result)
	facts := result.BusinessRelationFacts
	if result.Engine != "PYTHON_SAST" || facts["schemaVersion"] != "python-fastapi-sqlalchemy-facts/2" || facts["adapterVersion"] != "python-fastapi-sqlalchemy/2" {
		testingContext.Fatalf("unexpected Python value-origin contract: %#v", result)
	}
	operation := facts["operations"].([]any)[0].(map[string]any)
	origin := operation["valueUses"].([]any)[3].(map[string]any)["valueOrigin"].(map[string]any)
	if origin["schemaVersion"] != "python-value-origins/1" || origin["resolution"] != "LOCAL_ALIAS_CHAIN" || len(origin["bindings"].([]any)) != 2 || origin["relationship"] != "WORKER_REPORTED_BINDINGS_NOT_IDENTITY_OBJECT_OR_POLICY_PROOF" {
		testingContext.Fatalf("Python source bindings changed meaning: %#v", origin)
	}
}

func TestContractPythonDependenciesRetainProviderExitCandidates(testingContext *testing.T) {
	var result AnalysisResult
	strictDecode(testingContext, "analysis-result.python-dependencies.json", &result)
	facts := result.BusinessRelationFacts
	if result.Engine != "PYTHON_SAST" || facts["schemaVersion"] != "python-fastapi-sqlalchemy-facts/3" || facts["adapterVersion"] != "python-fastapi-sqlalchemy/3" {
		testingContext.Fatalf("unexpected Python dependency contract: %#v", result)
	}
	graph := facts["operations"].([]any)[0].(map[string]any)["dependencyGraph"].(map[string]any)
	if graph["schemaVersion"] != "python-dependency-bindings/1" || len(graph["bindings"].([]any)) != 3 || len(graph["roots"].([]any)) != 2 || graph["relationship"] != "WORKER_REPORTED_DEPENDENCY_AND_EXIT_SOURCES_NOT_IDENTITY_POLICY_OR_CONTROL_PROOF" {
		testingContext.Fatalf("Python dependencies gained unsupported trust: %#v", graph)
	}
}

func TestContractPythonWritesRetainOrderedSourceCandidates(testingContext *testing.T) {
	var result AnalysisResult
	strictDecode(testingContext, "analysis-result.python-writes.json", &result)
	facts := result.BusinessRelationFacts
	if result.Engine != "PYTHON_SAST" || facts["schemaVersion"] != "python-fastapi-sqlalchemy-facts/4" {
		testingContext.Fatalf("unexpected Python write contract: %#v", result)
	}
	graph := facts["operations"].([]any)[0].(map[string]any)["writeBindings"].(map[string]any)
	if graph["schemaVersion"] != "python-write-bindings/1" || len(graph["calls"].([]any)) != 2 || len(graph["writes"].([]any)) != 2 || graph["relationship"] != "WORKER_REPORTED_FIELD_WRITES_NOT_EFFECTIVE_SQL_TRANSACTION_OR_POLICY_PROOF" {
		testingContext.Fatalf("Python write candidates changed meaning: %#v", graph)
	}
}

func TestContractPhpAuthorizationFactsPreserveCrossFileNativeSources(testingContext *testing.T) {
	var result AnalysisResult
	strictDecode(testingContext, "analysis-result.php-authorization.json", &result)
	facts := result.BusinessRelationFacts
	if result.Engine != "PHP_SAST" || facts["schemaVersion"] != "php-laravel-eloquent-facts/1" || facts["completeness"] != "PARTIAL" {
		testingContext.Fatalf("unexpected PHP authorization contract: %#v", result)
	}
	operations := facts["operations"].([]any)
	routes := facts["routes"].([]any)
	if len(operations) != 2 || len(routes) != 1 || len(facts["resources"].([]any)) != 1 {
		testingContext.Fatalf("actual PHP candidates lost: %#v", facts)
	}
	route := routes[0].(map[string]any)
	if route["file"] != "app/Http/Controllers/Orders.php" || route["source"].(map[string]any)["file"] != "routes/web.php" {
		testingContext.Fatalf("cross-file PHP sources lost: %#v", route)
	}
}

func TestContractCsharpAuthorizationFactsRemainNativeSourceCandidates(testingContext *testing.T) {
	var result AnalysisResult
	strictDecode(testingContext, "analysis-result.csharp-authorization.json", &result)
	facts := result.BusinessRelationFacts
	if result.Engine != "CSHARP_SAST" || facts["schemaVersion"] != "csharp-aspnet-ef-facts/1" || facts["completeness"] != "PARTIAL" {
		testingContext.Fatalf("unexpected C# authorization contract: %#v", result)
	}
	resources := facts["resources"].([]any)
	if len(facts["operations"].([]any)) != 2 || len(facts["routes"].([]any)) != 1 || len(resources) != 1 {
		testingContext.Fatalf("native C# candidates lost: %#v", facts)
	}
	resource := resources[0].(map[string]any)
	if resource["declarationSource"].(map[string]any)["file"] != "Data/AppDb.cs" || resource["entitySource"].(map[string]any)["file"] != "Models/Order.cs" {
		testingContext.Fatalf("cross-file C# sources lost: %#v", resource)
	}
}

func TestContractAnalysisResultMinimal(t *testing.T) {
	var result AnalysisResult
	strictDecode(t, "analysis-result.minimal.json", &result)
	if result.State != StateCompleted || len(result.Findings) != 0 || result.Metrics.ElapsedMs != 1200 {
		t.Fatalf("minimal result 不符: %+v", result)
	}
}
