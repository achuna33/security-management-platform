package model

type AnalysisRequest struct {
	AnalysisRunID        string         `json:"analysisRunId"`
	TaskID               int64          `json:"taskId"`
	ProjectID            int64          `json:"projectId"`
	Revision             string         `json:"revision"`
	Engine               string         `json:"engine"`
	ArtifactPath         string         `json:"artifactPath"`
	ArtifactSha256       string         `json:"artifactSha256"`
	ArtifactType         string         `json:"artifactType"`
	ArtifactSize         int64          `json:"artifactSize"`
	Language             string         `json:"language"`
	Profile              string         `json:"profile"`
	ClasspathMode        string         `json:"classpathMode"`
	ChangedFiles         []string       `json:"changedFiles"`
	ImpactedMethods      []string       `json:"impactedMethods"`
	CandidateSinkMethods []string       `json:"candidateSinkMethods"`
	RuleCodes            []string       `json:"ruleCodes"`
	ModelPackVersion     string         `json:"modelPackVersion"`
	BaselineRunID        string         `json:"baselineRunId"`
	ResourceLimits       map[string]any `json:"resourceLimits"`
	AnalyzerOptions      map[string]any `json:"analyzerOptions"`
}

type AnalysisHandle struct {
	AnalysisRunID   string        `json:"analysisRunId"`
	Engine          string        `json:"engine"`
	State           AnalysisState `json:"state"`
	RequestedEngine string        `json:"requestedEngine"`
	EffectiveEngine string        `json:"effectiveEngine"`
	DegradedReason  string        `json:"degradedReason,omitempty"`
}

type AnalysisStatus struct {
	AnalysisRunID   string            `json:"analysisRunId"`
	Engine          string            `json:"engine"`
	State           AnalysisState     `json:"state"`
	Completeness    string            `json:"completeness,omitempty"`
	ProgressPercent int               `json:"progressPercent"`
	Stage           string            `json:"stage"`
	Message         string            `json:"message,omitempty"`
	RequestedEngine string            `json:"requestedEngine"`
	EffectiveEngine string            `json:"effectiveEngine"`
	DegradedReason  string            `json:"degradedReason,omitempty"`
	Metrics         *AnalysisMetrics  `json:"metrics,omitempty"`
	Warnings        []AnalysisWarning `json:"warnings,omitempty"`
	SubmittedAt     string            `json:"submittedAt,omitempty"`
	StartedAt       string            `json:"startedAt,omitempty"`
	CompletedAt     string            `json:"completedAt,omitempty"`
	QueueDepth      int               `json:"queueDepth,omitempty"`
	ActiveCount     int               `json:"activeCount,omitempty"`
}

type AnalysisState string

const (
	StateQueued    AnalysisState = "QUEUED"
	StateRunning   AnalysisState = "RUNNING"
	StateCompleted AnalysisState = "COMPLETED"
	StateFailed    AnalysisState = "FAILED"
	StateCancelled AnalysisState = "CANCELLED"
)

// IsTerminal 终态判定（Worker 运行记录 TTL 清理依据，GO-017）。
func (state AnalysisState) IsTerminal() bool {
	switch state {
	case StateCompleted, StateFailed, StateCancelled:
		return true
	}
	return false
}

type AnalysisResult struct {
	AnalysisRunID   string        `json:"analysisRunId"`
	State           AnalysisState `json:"state"`
	Completeness    string        `json:"completeness"`
	Engine          string        `json:"engine"`
	AnalyzerVersion string        `json:"analyzerVersion"`
	// AnalysisLevel 能力分级（GO-003）：AST_HEURISTIC / TYPE_AWARE / SSA_AWARE，
	// 结果与 UI 按该级别解读，未实现能力不得宣称高精度。
	AnalysisLevel         string                      `json:"analysisLevel,omitempty"`
	ModelPackVersion      string                      `json:"modelPackVersion"`
	Profile               string                      `json:"profile"`
	RequestedEngine       string                      `json:"requestedEngine"`
	EffectiveEngine       string                      `json:"effectiveEngine"`
	DegradedReason        string                      `json:"degradedReason,omitempty"`
	Findings              []UnifiedFinding            `json:"findings"`
	Metrics               AnalysisMetrics             `json:"metrics"`
	Artifacts             map[string]any              `json:"artifacts,omitempty"`
	CallGraph             map[string]any              `json:"callGraph"`
	BusinessRelationFacts map[string]any              `json:"businessRelationFacts,omitempty"`
	Warnings              []AnalysisWarning           `json:"warnings"`
	LegacyRuleResults     map[string][]map[string]any `json:"legacyRuleResults"`
}

type AnalysisMetrics struct {
	ElapsedMs             int64 `json:"elapsedMs"`
	RuleGroupCount        int   `json:"ruleGroupCount"`
	CandidateFindingCount int   `json:"candidateFindingCount"`
	PersistedFindingCount int   `json:"persistedFindingCount"`
	// 以下为 backend 契约字段（worker-v1 golden fixtures 锁定）；worker 不产出但必须容忍
	//（evidenceRowPersistedCount / vulnerabilityRowPersistedCount 为 backend 持久化统计，
	// 契约夹具锁定了 0 值也存在——不得加 omitempty，否则往返丢字段）
	EvidenceRowPersistedCount      int            `json:"evidenceRowPersistedCount"`
	VulnerabilityRowPersistedCount int            `json:"vulnerabilityRowPersistedCount"`
	FailedFileCount                int            `json:"failedFileCount,omitempty"`
	FailedRuleCount                int            `json:"failedRuleCount,omitempty"`
	TimedOutStageCount             int            `json:"timedOutStageCount,omitempty"`
	TruncatedResultCount           int            `json:"truncatedResultCount,omitempty"`
	PersistenceFailureCount        int            `json:"persistenceFailureCount,omitempty"`
	StageMetrics                   map[string]any `json:"stageMetrics,omitempty"`
}

type AnalysisWarning struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Stage    string `json:"stage,omitempty"`
	Severity string `json:"severity,omitempty"`
	RuleID   int64  `json:"ruleId,omitempty"` // backend 契约字段，worker 仅容忍
	Count    int    `json:"count,omitempty"`
	Path     string `json:"path,omitempty"`
	// 以下为 backend 契约字段（classpath 相关），worker 不产出但必须容忍
	UnresolvedClassCount    int            `json:"unresolvedClassCount,omitempty"`
	SampleUnresolvedClasses []string       `json:"sampleUnresolvedClasses,omitempty"`
	RequestedClasspathMode  string         `json:"requestedClasspathMode,omitempty"`
	EffectiveClasspathMode  string         `json:"effectiveClasspathMode,omitempty"`
	Details                 map[string]any `json:"details,omitempty"`
}

type UnifiedFinding struct {
	FindingKey        string           `json:"findingKey"`
	ProjectID         int64            `json:"projectId"`
	AuditTaskID       int64            `json:"auditTaskId"`
	VulnerabilityID   int64            `json:"vulnerabilityId,omitempty"` // backend 落库后回填，worker 仅容忍
	Engine            string           `json:"engine"`
	EngineVersion     string           `json:"engineVersion"`
	AlgorithmVersion  string           `json:"algorithmVersion"`
	RuleCode          string           `json:"ruleCode"`
	RuleVersion       string           `json:"ruleVersion"`
	Title             string           `json:"title"`
	Description       string           `json:"description"`
	Recommendation    string           `json:"recommendation"`
	RulePattern       string           `json:"rulePattern"`
	Type              string           `json:"type"`
	Severity          string           `json:"severity"`
	File              string           `json:"file"`
	Line              int              `json:"line"`
	MethodName        string           `json:"methodName"`
	ProofStatus       string           `json:"proofStatus"`
	ConfidenceScore   float64          `json:"confidenceScore"`
	DegradationReason string           `json:"degradationReason,omitempty"`
	Evidence          []EvidenceStep   `json:"evidence"`
	Chains            []map[string]any `json:"chains,omitempty"`
	ScoreBreakdown    map[string]any   `json:"scoreBreakdown,omitempty"`
}

type EvidenceStep struct {
	Sequence        int            `json:"sequence"`
	Kind            string         `json:"kind"`
	Role            string         `json:"role"`
	File            string         `json:"file,omitempty"`
	Line            int            `json:"line,omitempty"`
	MethodName      string         `json:"methodName,omitempty"`
	MethodSignature string         `json:"methodSignature,omitempty"`
	LogicalID       string         `json:"logicalId,omitempty"`
	Variable        string         `json:"variable,omitempty"`
	TaintState      string         `json:"taintState,omitempty"`
	Description     string         `json:"description,omitempty"`
	Attributes      map[string]any `json:"attributes,omitempty"`
}

type GraphNode struct {
	SourceBoundary  *SourceMethodBoundary `json:"sourceBoundary,omitempty"`
	ID              string                `json:"id"`
	LogicalID       string                `json:"logicalId"`
	Name            string                `json:"name"`
	ClassName       string                `json:"className"`
	Signature       string                `json:"signature"`
	Language        string                `json:"language"`
	File            string                `json:"file"`
	StartLine       int                   `json:"startLine"`
	EndLine         int                   `json:"endLine"`
	PackageName     string                `json:"packageName"`
	ReceiverType    string                `json:"receiverType,omitempty"`
	ModulePath      string                `json:"modulePath"`
	SyntheticReason string                `json:"syntheticReason,omitempty"`
}

type SourceMethodBoundary struct {
	ContractVersion  int    `json:"contractVersion"`
	File             string `json:"file"`
	MethodName       string `json:"methodName"`
	QualifiedName    string `json:"qualifiedName"`
	SourceSha256     string `json:"sourceSha256"`
	ByteStart        int    `json:"byteStart"`
	ByteEndExclusive int    `json:"byteEndExclusive"`
	Parser           string `json:"parser"`
	ParserVersion    string `json:"parserVersion"`
	ParseStatus      string `json:"parseStatus"`
	BodyState        string `json:"bodyState"`
}

type GraphEdge struct {
	CallerID     string `json:"callerId"`
	CalleeID     string `json:"calleeId"`
	Line         int    `json:"line,omitempty"`
	CallExpr     string `json:"callExpr,omitempty"`
	DispatchType string `json:"dispatchType,omitempty"`
	Confidence   string `json:"confidence,omitempty"`
	ArgMapping   []int  `json:"argMapping,omitempty"`
}
