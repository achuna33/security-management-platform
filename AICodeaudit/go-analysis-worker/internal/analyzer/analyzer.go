package analyzer

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"com.codeaudit/go-analysis-worker/internal/model"
)

// AnalyzerVersion is the wire engineVersion for GO_DEEP findings and capabilities.auditDialect.
const AnalyzerVersion = "go-deep-ast/0.4.0"

// analysisLevel 能力分级（GO-003 短期方案）：当前引擎为 AST + 静态类型提示的
// 启发式分析，未接入 go/types / SSA / 指针分析，结果须按该级别解读。
const analysisLevel = "AST_HEURISTIC"

// builtinRuleCodes 是后端 sast_rules 内置 Go 检测器的全部规则键。
// 所有内置检测分支只按精确键触发，避免自定义规则码因子串巧合
// （例如 go-oauth-redirect 含 "auth"）误触发内置检测器。
var builtinRuleCodes = map[string]bool{
	"go-sql-injection":            true,
	"go-command-injection":        true,
	"go-path-traversal":           true,
	"go-ssrf":                     true,
	"go-xss":                      true,
	"go-open-redirect":            true,
	"go-insecure-tls":             true,
	"go-hardcoded-credential":     true,
	"go-weak-crypto":              true,
	"go-weak-random":              true,
	"go-jwt-auth-bypass":          true,
	"go-auth-middleware-bypass":   true,
	"go-unsafe-usage":             true,
	"go-race-condition":           true,
	"go-goroutine-leak":           true,
	"go-csrf":                     true,
	"go-insecure-deserialization": true,
	"go-information-leak":         true,
	"go-template-injection":       true,
	"go-idor":                     true,
}

func isBuiltinRule(code string) bool {
	return builtinRuleCodes[strings.ToLower(strings.TrimSpace(code))]
}

func isBuiltinTaintRule(code string) bool {
	switch strings.ToLower(strings.TrimSpace(code)) {
	case "go-sql-injection", "go-command-injection", "go-path-traversal", "go-ssrf",
		"go-xss", "go-open-redirect", "go-information-leak", "go-idor":
		return true
	}
	return false
}

var (
	errCancelled            = errors.New("analysis cancelled")
	credentialName          = regexp.MustCompile(`(?i)(password|passwd|secret|token|api_?key|access_?key|private_?key|credential)`)
	maxZipEntries           = 20000
	maxZipTotalBytes  int64 = 256 * 1024 * 1024
	maxSingleFileSize int64 = 32 * 1024 * 1024
	// maxPathsHardCeiling maxPathsPerFinding 的安全上限（GO-015：防任意配置撑爆内存/响应体）。
	maxPathsHardCeiling = 100
)

type Analyzer interface {
	Analyze(context.Context, model.AnalysisRequest) (*model.AnalysisResult, error)
}

type astAnalyzer struct{}

type analyzerOptions struct {
	includeTests         bool
	includeGenerated     bool
	emitNegativeVerdicts bool
	maxCallDepth         int
	maxPaths             int
	maxFiles             int
	maxBytes             int64
	maxFileBytes         int64
	timeoutSeconds       int
}

func New() Analyzer {
	return &astAnalyzer{}
}

type sourceFile struct {
	path string
	data []byte
}

type parsedFile struct {
	data         []byte
	sourceSha256 string
	path         string
	ast          *ast.File
	imports      map[string]string
	packageName  string
}

type function struct {
	id              string
	name            string
	receiver        string
	receiverVar     string
	signature       string
	file            string
	startLine       int
	endLine         int
	packagePath     string
	modulePath      string
	decl            *ast.FuncDecl
	parsedFile      *parsedFile
	params          []string
	paramIndexes    map[string]int
	paramTypes      map[string]string
	localVarTypes   map[string]string
	resultParams    []string
	// variadic 形参表是否变参（`args ...string`）：超出形参个数的实参按
	// 最后一个形参绑定传播，不再直接跳过。
	variadic        bool
	synthetic       bool
	syntheticReason string
}

type localCall struct {
	caller     *function
	callee     *function
	call       *ast.CallExpr
	line       int
	expression string
	argMapping []int
	dispatch   string
	confidence string
}

type sourceOrigin struct {
	file           string
	line           int
	method         string
	logicalID      string
	variable       string
	role           string
	depth          int
	sourceKind     string
	entryNode      string
	sourceRuleCode string
	bindingCauses  []string
	sanitizedRules map[string]bool
	possible       bool
	evidence       []model.EvidenceStep
}

type analysisState struct {
	request          model.AnalysisRequest
	fset             *token.FileSet
	functions        []*function
	byID             map[string]*function
	byPackageName    map[string]map[string][]*function
	methodsByName    map[string][]*function
	calls            []*localCall
	unknownCalls     []*unknownCall
	callsByCaller    map[string][]*localCall
	closuresByNode   map[*ast.FuncLit]*function
	functionBindings map[string]map[string][]*function
	typeDecls        *typeIndex
	returnSummaries  map[string]map[int]map[string]sourceOrigin
	// closureRanges 闭包体 token 区间：宿主函数分析时跳过闭包拥有的节点
	//（闭包作为合成函数独立分析，避免同一 sink 被两个上下文重复判定）。
	closureRanges []closureRange
	warnings      []model.AnalysisWarning
	rules         []rule
	modulePath    string
	modulePaths   map[string]string
	options       analyzerOptions
	sinkCatalog   *sinkCatalog
	sanitizers    *sanitizerCatalog
	packageVars   map[string]bool
	// packageVarTypes 包级变量声明类型（packagePath -> varName -> 类型名），
	// 供 variableTypeName 解析 `var db *sql.DB` 的接收者静态类型（sink 身份可证）。
	packageVarTypes map[string]map[string]string
	// globalVarTaint 包级变量污点池（上下文不敏感）：任一函数把包级变量写脏后，
	// 其余函数读取同名包级变量即可获得污点（只增不杀的保守合并）。
	globalVarTaint map[string]map[string]sourceOrigin
	// closureHosts 闭包合成函数 id → 直接外层函数（nil = 包级变量持有的闭包）。
	closureHosts map[string]*function
	// closureCaptures 闭包合成函数 id → 捕获的自由标识符集合（外层链上可见的变量名）。
	closureCaptures map[string]map[string]bool
	// captureTaint 闭包捕获污点不动点状态：closureID -> 捕获变量名 -> origins。
	captureTaint map[string]map[string]map[string]sourceOrigin
	// localDeclsCache 函数局部声明名缓存（污点不动点逐轮复用，避免重复扫描）。
	localDeclsCache map[string]map[string]bool
	// entryParamSources 入口形参源（fnID -> paramIndex -> origin）：gRPC servicer
	// request 形参、GraphQL resolver 输入形参等"形参即污点源"的非 Web 入口。
	entryParamSources map[string]map[int]sourceOrigin
	// registeredHandlerTypes 经 RegisterXxxServer/Handler 注册的接收者类型简单名。
	registeredHandlerTypes map[string]bool
	// parsedFiles 解析后的文件集（gRPC 注册扫描等后置阶段复用）。
	parsedFiles []*parsedFile
	// routes 路由注册 facts（8a，落在 callGraph["routes"]）。
	routes []routeFact
	// entryFunctions 被注册为入口的 handler 函数 id 集（路由注册等），
	// classifySource 的 Web 上下文兜底据此放行框架入口。
	entryFunctions map[string]bool
	partial        bool
	unresolved     int
	// varTypeInFlight 正在经 typeOfAssignedCall 推断类型的变量（key=caller.id+"#"+name）。
	// `x := x.M(...)` 自引用与 a/b 互引赋值会让
	// typeOfAssignedCall→resolveCall→resolveMethodCall→typeOfAssignedCall 成环，
	// 无此防护将栈溢出（fatal error 拖垮整个 worker 进程）。
	varTypeInFlight map[string]bool
}

// closureRange 闭包 [start, end) token 区间与所属合成函数。
type closureRange struct {
	start, end token.Pos
	fn         *function
}

// ownedByOtherClosure 位置属于另一函数拥有的闭包体（当前函数应跳过）。
// 嵌套闭包下按"最内层包含区间"归属：内层闭包体的位置同时落在外层区间内，
// 必须归最内层闭包所有，否则内层闭包分析自身函数体时会被外层区间误跳过。
func (s *analysisState) ownedByOtherClosure(owner *function, pos token.Pos) bool {
	var innermost *closureRange
	for index := range s.closureRanges {
		current := &s.closureRanges[index]
		if pos >= current.start && pos < current.end &&
			(innermost == nil || current.start >= innermost.start) {
			innermost = current
		}
	}
	return innermost != nil && innermost.fn != owner
}

// localDeclarations 函数局部声明名（参数/结果/:=/var），带缓存供污点不动点
// 逐轮复用；用于包级变量遮蔽判定（raceLocalDeclarations 同源口径）。
func (s *analysisState) localDeclarations(function *function) map[string]bool {
	if function == nil || function.id == "" {
		return map[string]bool{}
	}
	if cached, ok := s.localDeclsCache[function.id]; ok {
		return cached
	}
	decls := map[string]bool{}
	if function.decl != nil {
		decls = raceLocalDeclarations(function)
	}
	s.localDeclsCache[function.id] = decls
	return decls
}

type unknownCall struct {
	caller     *function
	id         string
	line       int
	expression string
	dispatch   string
	confidence string
}

type rule struct {
	code                        string
	title                       string
	description                 string
	severity                    string
	kind                        string
	sourcePatterns              []string
	sinkPatterns                []string
	sanitizerPatterns           []string
	sinkArgumentIndexes         []int
	sourcePatternsConfigured    bool
	sinkPatternsConfigured      bool
	sanitizerPatternsConfigured bool
}

func (a *astAnalyzer) Analyze(ctx context.Context, request model.AnalysisRequest) (*model.AnalysisResult, error) {
	started := time.Now()
	options := parseAnalyzerOptions(request)
	inlineFiles := parseInlineArtifacts(request.AnalyzerOptions["inlineTextArtifacts"], options)
	hasInline := len(inlineFiles) > 0 || hasInlineArtifactEntries(request.AnalyzerOptions["inlineTextArtifacts"])
	if strings.TrimSpace(request.ArtifactPath) == "" && !hasInline {
		return nil, errors.New("artifactPath is required")
	}
	if options.timeoutSeconds > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(options.timeoutSeconds)*time.Second)
		defer cancel()
	}
	var files []sourceFile
	var warnings []model.AnalysisWarning
	if hasInline {
		files = inlineFiles
	} else {
		var err error
		files, warnings, err = loadSourceFiles(request.ArtifactPath, options)
		if err != nil {
			return nil, err
		}
	}
	rules, ruleWarnings := rulesFromRequest(request)
	warnings = append(warnings, ruleWarnings...)
	sinks, sinkWarnings := loadSinkCatalog()
	warnings = append(warnings, sinkWarnings...)
	sanitizers, sanitizerWarnings := loadSanitizerCatalog()
	warnings = append(warnings, sanitizerWarnings...)
	state := &analysisState{
		request:          request,
		fset:             token.NewFileSet(),
		byID:             make(map[string]*function),
		byPackageName:    make(map[string]map[string][]*function),
		methodsByName:    make(map[string][]*function),
		callsByCaller:    make(map[string][]*localCall),
		closuresByNode:   make(map[*ast.FuncLit]*function),
		functionBindings: make(map[string]map[string][]*function),
		warnings:         warnings,
		rules:            rules,
		options:          options,
		sinkCatalog:       sinks,
		sanitizers:        sanitizers,
		packageVars:       make(map[string]bool),
		packageVarTypes:   make(map[string]map[string]string),
		globalVarTaint:    make(map[string]map[string]sourceOrigin),
		closureHosts:      make(map[string]*function),
		closureCaptures:   make(map[string]map[string]bool),
		localDeclsCache:   make(map[string]map[string]bool),
		entryFunctions:    make(map[string]bool),
		entryParamSources: make(map[string]map[int]sourceOrigin),
		varTypeInFlight:   make(map[string]bool),
		modulePaths:       findModulePaths(files),
	}
	if len(files) == 0 {
		return nil, errors.New("no Go source files found in artifact")
	}
	state.modulePath = findModulePath(files)
	if state.modulePath == "" {
		state.modulePath = fallbackModulePath(request.ArtifactPath)
		state.partial = true
		state.warnings = append(state.warnings, warning(
			"GO_MODULE_NOT_FOUND",
			"go.mod was not found; using an artifact-derived module name",
			"PARSE", "WARNING"))
	}

	parsedFiles := state.parseFiles(ctx, files)
	if err := state.handleContext(ctx); err != nil {
		return nil, err
	}
	state.parsedFiles = parsedFiles
	state.indexTypeDecls(parsedFiles)
	state.indexFunctions(parsedFiles)
	state.indexClosures(parsedFiles)
	state.indexFunctionBindings()
	state.indexCalls(ctx)
	if err := state.handleContext(ctx); err != nil {
		return nil, err
	}
	state.indexEntryParamSources(ctx, parsedFiles)
	state.routes = state.extractRouteFacts(ctx)
	findings := state.taintFindings(ctx)
	if err := state.handleContext(ctx); err != nil {
		return nil, err
	}
	findings = append(findings, state.directPatternFindings(ctx)...)
	if err := state.handleContext(ctx); err != nil {
		return nil, err
	}
	findings = deduplicateFindings(findings)
	businessFacts := state.sqlResourceFacts(ctx, parsedFiles)
	if err := state.handleContext(ctx); err != nil {
		return nil, err
	}
	graph := map[string]any{
		"nodes": state.graphNodes(),
		"edges": state.graphEdges(),
	}
	// 路由注册 facts（8a 新增键；worker-v2 schema 对 callGraph 允许附加属性）：
	// [{method, path, handlerLogicalId, framework, file, line}]。
	graphRoutes := make([]map[string]any, 0, len(state.routes))
	for _, route := range state.routes {
		graphRoutes = append(graphRoutes, map[string]any{
			"method":           route.Method,
			"path":             route.Path,
			"handlerLogicalId": route.HandlerLogicalID,
			"framework":        route.Framework,
			"file":             route.File,
			"line":             route.Line,
		})
	}
	graph["routes"] = graphRoutes
	completeness := "COMPLETE"
	if state.partial || len(state.warnings) > 0 {
		completeness = "PARTIAL"
	}
	result := &model.AnalysisResult{
		AnalysisRunID:         request.AnalysisRunID,
		State:                 model.StateCompleted,
		Completeness:          completeness,
		Engine:                defaultString(request.Engine, "GO_DEEP"),
		AnalyzerVersion:       AnalyzerVersion,
		AnalysisLevel:         analysisLevel,
		ModelPackVersion:      request.ModelPackVersion,
		Profile:               request.Profile,
		RequestedEngine:       defaultString(request.Engine, "GO_DEEP"),
		EffectiveEngine:       defaultString(request.Engine, "GO_DEEP"),
		Findings:              findings,
		CallGraph:             graph,
		BusinessRelationFacts: businessFacts,
		Warnings:              state.warnings,
		LegacyRuleResults:     map[string][]map[string]any{},
		Metrics: model.AnalysisMetrics{
			ElapsedMs:             time.Since(started).Milliseconds(),
			RuleGroupCount:        len(state.rules),
			CandidateFindingCount: len(findings),
			PersistedFindingCount: 0,
			StageMetrics: map[string]any{
				"sourceFileCount":     len(files),
				"functionCount":       len(state.functions),
				"callEdgeCount":       len(state.calls) + len(state.unknownCalls),
				"unresolvedCallCount": state.unresolved,
				"modulePath":          state.modulePath,
				"analysisLevel":       analysisLevel,
				"maxCallDepth":        state.options.maxCallDepth,
				"maxPathsPerFinding":  state.options.maxPaths,
				"timeoutSeconds":      state.options.timeoutSeconds,
				"timedOut":            state.partial && errors.Is(ctx.Err(), context.DeadlineExceeded),
			},
		},
	}
	return result, nil
}

func loadSourceFiles(artifactPath string, options analyzerOptions) ([]sourceFile, []model.AnalysisWarning, error) {
	info, err := os.Stat(artifactPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read artifact: %w", err)
	}
	if info.IsDir() {
		return loadDirectory(artifactPath, options)
	}
	if strings.EqualFold(filepath.Ext(artifactPath), ".zip") {
		return loadZip(artifactPath, options)
	}
	return nil, nil, fmt.Errorf("artifact must be a source directory or .zip: %s", artifactPath)
}

func loadDirectory(root string, options analyzerOptions) ([]sourceFile, []model.AnalysisWarning, error) {
	var files []sourceFile
	var warnings []model.AnalysisWarning
	maxFiles, maxTotalBytes := options.maxFiles, options.maxBytes
	var totalBytes int64
	err := filepath.Walk(root, func(filename string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			warnings = append(warnings, warning("GO_SOURCE_READ_FAILED", walkErr.Error(), "INGEST", "WARNING"))
			return nil
		}
		if info.IsDir() {
			if ignoredDirectory(info.Name()) && filename != root {
				return filepath.SkipDir
			}
			return nil
		}
		relative, err := filepath.Rel(root, filename)
		if err != nil || !wantedFile(relative, options) {
			return nil
		}
		if len(files) >= maxFiles {
			return fmt.Errorf("source contains more than %d eligible files", maxFiles)
		}
		if info.Size() > options.maxFileBytes {
			warnings = append(warnings, warning("GO_FILE_TOO_LARGE",
				"source file exceeds size limit: "+filepath.ToSlash(relative), "INGEST", "WARNING"))
			return nil
		}
		totalBytes += info.Size()
		if totalBytes > maxTotalBytes {
			return fmt.Errorf("source content exceeds %d bytes", maxTotalBytes)
		}
		data, err := os.ReadFile(filename)
		if err != nil {
			warnings = append(warnings, warning("GO_SOURCE_READ_FAILED", err.Error(), "INGEST", "WARNING"))
			return nil
		}
		if !options.includeGenerated && generatedFileContent(data) {
			return nil
		}
		files = append(files, sourceFile{path: filepath.ToSlash(relative), data: data})
		return nil
	})
	return files, warnings, err
}

func loadZip(filename string, options analyzerOptions) ([]sourceFile, []model.AnalysisWarning, error) {
	reader, err := zip.OpenReader(filename)
	if err != nil {
		return nil, nil, fmt.Errorf("open zip artifact: %w", err)
	}
	defer reader.Close()
	var files []sourceFile
	var warnings []model.AnalysisWarning
	maxFiles, maxTotalBytes := options.maxFiles, options.maxBytes
	var total int64
	for _, entry := range reader.File {
		if len(reader.File) > maxZipEntries || len(reader.File) > maxFiles {
			return nil, nil, fmt.Errorf("zip contains more than %d entries", minInt(maxZipEntries, maxFiles))
		}
		name, safe := normalizeZipEntryName(entry.Name)
		if !safe {
			warnings = append(warnings, warning(
				"GO_ZIP_ENTRY_UNSAFE",
				"skipping unsafe zip entry path: "+entry.Name,
				"INGEST", "WARNING"))
			continue
		}
		if entry.FileInfo().IsDir() || !wantedFile(name, options) {
			continue
		}
		if len(files) >= maxFiles {
			return nil, nil, fmt.Errorf("source contains more than %d eligible files", maxFiles)
		}
		if entry.UncompressedSize64 > uint64(options.maxFileBytes) {
			warnings = append(warnings, warning("GO_FILE_TOO_LARGE",
				"zip entry exceeds size limit: "+name, "INGEST", "WARNING"))
			continue
		}
		total += int64(entry.UncompressedSize64)
		if total > minInt64(maxZipTotalBytes, maxTotalBytes) {
			return nil, nil, fmt.Errorf("zip source content exceeds %d bytes", minInt64(maxZipTotalBytes, maxTotalBytes))
		}
		stream, err := entry.Open()
		if err != nil {
			warnings = append(warnings, warning("GO_SOURCE_READ_FAILED", err.Error(), "INGEST", "WARNING"))
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(stream, options.maxFileBytes+1))
		_ = stream.Close()
		if readErr != nil {
			warnings = append(warnings, warning("GO_SOURCE_READ_FAILED", readErr.Error(), "INGEST", "WARNING"))
			continue
		}
		if int64(len(data)) > options.maxFileBytes {
			warnings = append(warnings, warning("GO_FILE_TOO_LARGE",
				"zip entry exceeds size limit: "+name, "INGEST", "WARNING"))
			continue
		}
		if !options.includeGenerated && generatedFileContent(data) {
			continue
		}
		files = append(files, sourceFile{path: name, data: data})
	}
	return files, warnings, nil
}

func hasInlineArtifactEntries(raw any) bool {
	entries, ok := raw.([]any)
	return ok && len(entries) > 0
}

// parseInlineArtifacts 解析 analyzerOptions.inlineTextArtifacts（[{path, content}]），
// 仅接受安全路径的 .go 文件并套用与磁盘/zip 工件一致的规模限制，供规则试跑等场景内联提供样例代码。
func parseInlineArtifacts(raw any, options analyzerOptions) []sourceFile {
	entries, ok := raw.([]any)
	if !ok {
		return nil
	}
	var files []sourceFile
	var total int64
	for _, entry := range entries {
		item, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		name, _ := item["path"].(string)
		content, _ := item["content"].(string)
		name, safe := normalizeZipEntryName(name)
		if !safe || !strings.HasSuffix(name, ".go") {
			continue
		}
		if len(files) >= options.maxFiles {
			break
		}
		if int64(len(content)) > options.maxFileBytes {
			continue
		}
		total += int64(len(content))
		if total > options.maxBytes {
			break
		}
		files = append(files, sourceFile{path: name, data: []byte(content)})
	}
	return files
}

func normalizeZipEntryName(raw string) (string, bool) {
	name := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if name == "" || strings.HasPrefix(name, "/") || windowsDrivePath(name) {
		return "", false
	}
	cleaned := path.Clean(name)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false
	}
	return cleaned, true
}

func windowsDrivePath(name string) bool {
	return len(name) >= 2 &&
		((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= 'A' && name[0] <= 'Z')) &&
		name[1] == ':'
}

// versionSegment 判断导入路径尾段是否为语义化版本后缀（v2/v3/...）。
func versionSegment(segment string) bool {
	if len(segment) < 2 || segment[0] != 'v' {
		return false
	}
	for _, char := range segment[1:] {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func ignoredDirectory(name string) bool {
	switch name {
	case ".git", ".idea", ".vscode", "node_modules", "testdata":
		return true
	default:
		return false
	}
}

func wantedFile(name string, options analyzerOptions) bool {
	base := path.Base(name)
	if base == "go.mod" {
		return true
	}
	if !strings.HasSuffix(name, ".go") {
		return false
	}
	if !options.includeTests && strings.HasSuffix(name, "_test.go") {
		return false
	}
	if !options.includeGenerated {
		return !isGeneratedGoFile(name)
	}
	return true
}

func isGeneratedGoFile(name string) bool {
	return strings.HasSuffix(name, ".gen.go") || strings.HasSuffix(name, ".generated.go") ||
		strings.Contains(path.Base(name), "_generated.")
}

func generatedFileContent(data []byte) bool {
	for index, line := range strings.Split(string(data), "\n") {
		if index >= 20 {
			return false
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "// Code generated ") &&
			strings.Contains(line, "DO NOT EDIT.") {
			return true
		}
	}
	return false
}

func findModulePath(files []sourceFile) string {
	for _, file := range files {
		if path.Base(file.path) != "go.mod" {
			continue
		}
		if module := modulePathFromData(file.data); module != "" {
			return module
		}
	}
	return ""
}

func findModulePaths(files []sourceFile) map[string]string {
	modules := make(map[string]string)
	for _, file := range files {
		if path.Base(file.path) != "go.mod" {
			continue
		}
		if module := modulePathFromData(file.data); module != "" {
			modules[path.Dir(file.path)] = module
		}
	}
	return modules
}

func modulePathFromData(data []byte) string {
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "module" {
			return strings.TrimSpace(fields[1])
		}
	}
	return ""
}

func fallbackModulePath(artifactPath string) string {
	name := filepath.Base(filepath.Clean(artifactPath))
	name = strings.TrimSuffix(name, filepath.Ext(name))
	name = regexp.MustCompile(`[^A-Za-z0-9._/-]`).ReplaceAllString(name, "_")
	return "artifact/" + defaultString(name, "go-project")
}

func (s *analysisState) parseFiles(ctx context.Context, files []sourceFile) []*parsedFile {
	var parsed []*parsedFile
	for _, file := range files {
		if err := contextError(ctx); err != nil {
			return parsed
		}
		if !strings.HasSuffix(file.path, ".go") {
			continue
		}
		astFile, err := parser.ParseFile(s.fset, file.path, file.data, parser.ParseComments)
		if err != nil {
			s.partial = true
			s.warnings = append(s.warnings, warning("GO_PARSE_FAILED",
				err.Error(), "PARSE", "WARNING"))
			continue
		}
		imports := make(map[string]string)
		for _, spec := range astFile.Imports {
			importPath, _ := strconv.Unquote(spec.Path.Value)
			alias := path.Base(importPath)
			if spec.Name != nil {
				alias = spec.Name.Name
			}
			imports[alias] = importPath
			// 版本后缀模块（github.com/x/jwt/v5）的包名是 v5 前一段（jwt），
			// 源码按真实包名引用；两个别名都登记，限定名解析才能对上。
			if versionSegment(alias) {
				if previous := path.Base(path.Dir(importPath)); previous != "." && previous != "/" {
					if _, conflict := imports[previous]; !conflict {
						imports[previous] = importPath
					}
				}
			}
		}
		parsed = append(parsed, &parsedFile{
			data:         file.data,
			sourceSha256: fmt.Sprintf("%x", sha256.Sum256(file.data)),
			path:         file.path,
			ast:          astFile,
			imports:      imports,
			packageName:  astFile.Name.Name,
		})
	}
	return parsed
}

func (s *analysisState) indexFunctions(files []*parsedFile) {
	for _, parsed := range files {
		packagePath := s.packagePath(parsed.path)
		modulePath, _ := s.moduleForFile(parsed.path)
		for _, decl := range parsed.ast.Decls {
			// 收集包级变量名（含无初始化的 var 声明），供 go-race-condition 检测
			// read-modify-write；显式类型的声明同时登记类型，供接收者静态类型解析。
			if generic, ok := decl.(*ast.GenDecl); ok && generic.Tok == token.VAR {
				for _, spec := range generic.Specs {
					if valueSpec, specOK := spec.(*ast.ValueSpec); specOK {
						typeName := ""
						if valueSpec.Type != nil {
							typeName = formatNode(s.fset, valueSpec.Type)
						} else if len(valueSpec.Values) == 1 {
							typeName = inferredTypeOfValue(nil, valueSpec.Values[0])
						}
						for _, name := range valueSpec.Names {
							s.packageVars[name.Name] = true
							if typeName != "" {
								if s.packageVarTypes[packagePath] == nil {
									s.packageVarTypes[packagePath] = make(map[string]string)
								}
								s.packageVarTypes[packagePath][name.Name] = typeName
							}
						}
					}
				}
			}
			funcDecl, ok := decl.(*ast.FuncDecl)
			if !ok || funcDecl.Body == nil {
				continue
			}
			receiver := receiverType(funcDecl.Recv)
			signature := formatNode(s.fset, funcDecl.Type)
			logicalID := logicalID(packagePath, receiver, funcDecl.Name.Name, signature)
			fn := &function{
				id:           logicalID,
				name:         funcDecl.Name.Name,
				receiver:     receiver,
				receiverVar:  receiverVarName(funcDecl.Recv),
				signature:    "func " + strings.TrimSpace(signature),
				file:         parsed.path,
				startLine:    s.fset.Position(funcDecl.Pos()).Line,
				endLine:      s.fset.Position(funcDecl.End()).Line,
				packagePath:  packagePath,
				modulePath:   modulePath,
				decl:         funcDecl,
				parsedFile:   parsed,
				paramIndexes: make(map[string]int),
			}
			fn.params = parameterNames(funcDecl.Type.Params)
			fn.variadic = variadicParams(funcDecl.Type.Params)
			for index, name := range fn.params {
				fn.paramIndexes[name] = index
			}
			fn.paramTypes = parameterTypes(s.fset, funcDecl.Type.Params)
			fn.resultParams = resultParameterNames(s.fset, funcDecl.Type.Results)
			fn.localVarTypes = collectLocalVarTypes(s.fset, fn)
			s.registerFunction(fn)
		}
	}
	sort.Slice(s.functions, func(i, j int) bool { return s.functions[i].id < s.functions[j].id })
}

// registerFunction 登记函数到各索引（含项目级方法集，服务接口分派）。
func (s *analysisState) registerFunction(fn *function) {
	s.functions = append(s.functions, fn)
	s.byID[fn.id] = fn
	if s.byPackageName[fn.packagePath] == nil {
		s.byPackageName[fn.packagePath] = make(map[string][]*function)
	}
	s.byPackageName[fn.packagePath][fn.name] =
		append(s.byPackageName[fn.packagePath][fn.name], fn)
	if fn.receiver != "" {
		s.methodsByName[fn.name] = append(s.methodsByName[fn.name], fn)
	}
}

func (s *analysisState) packagePath(filename string) string {
	if vendored := vendoredImportPath(filename); vendored != "" {
		return vendored
	}
	modulePath, moduleDir := s.moduleForFile(filename)
	dir := path.Dir(filename)
	if moduleDir != "." && strings.HasPrefix(dir, moduleDir) {
		rel := strings.TrimPrefix(strings.TrimPrefix(dir, moduleDir), "/")
		if rel == "" || rel == "." {
			return modulePath
		}
		return strings.TrimSuffix(modulePath, "/") + "/" + rel
	}
	if dir == "." {
		return modulePath
	}
	return strings.TrimSuffix(modulePath, "/") + "/" + strings.TrimPrefix(dir, "./")
}

// vendoredImportPath 实现 go module vendoring 语义：文件位于 vendor/ 段之下时，
// 其后的路径即导入路径（"vendor/example.com/lib/util.go" → "example.com/lib"）。
// 依赖拉取器（go mod vendor）产物由此与业务代码的 import 串对上键，跨包调用可解析建边；
// 段匹配必须是完整的 "vendor" 目录段，避免误伤 "myvendor/" 一类前缀。
// 余段不足两段（无 host/repo 形态）返回空，交回主流程推导。
func vendoredImportPath(filename string) string {
	segments := strings.Split(filepath.ToSlash(filename), "/")
	for i, segment := range segments {
		if segment != "vendor" || i+1 >= len(segments) {
			continue
		}
		rest := strings.Join(segments[i+1:], "/")
		if strings.Contains(rest, "/") {
			return path.Dir(rest)
		}
		return ""
	}
	return ""
}

func (s *analysisState) moduleForFile(filename string) (string, string) {
	if len(s.modulePaths) == 0 {
		return s.modulePath, "."
	}
	dir := path.Dir(filename)
	bestDir := ""
	bestModule := ""
	for moduleDir, module := range s.modulePaths {
		if moduleDir == "." {
			if bestDir == "" {
				bestDir, bestModule = moduleDir, module
			}
			continue
		}
		if dir == moduleDir || strings.HasPrefix(dir, moduleDir+"/") {
			if len(moduleDir) > len(bestDir) {
				bestDir, bestModule = moduleDir, module
			}
		}
	}
	if bestModule == "" {
		return s.modulePath, "."
	}
	return bestModule, defaultString(bestDir, ".")
}

func (s *analysisState) indexCalls(ctx context.Context) {
	for _, caller := range s.functions {
		if err := contextError(ctx); err != nil {
			return
		}
		ast.Inspect(caller.decl.Body, func(node ast.Node) bool {
			if node == nil || contextError(ctx) != nil {
				return false
			}
			// 闭包体内的调用归闭包合成函数（宿主上下文的绑定/状态不适用）；
			// 不跳过会产生 host→callee 与 closure→callee 双边，调用边重复归属。
			if s.ownedByOtherClosure(caller, node.Pos()) {
				return false
			}
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			candidates, dispatch, confidence := s.resolveCall(caller, call)
			if len(candidates) == 0 {
				if mightBeLocalCall(call) {
					s.unresolved++
					expression := formatNode(s.fset, call)
					hash := sha256.Sum256([]byte(caller.id + "\x00" + expression + "\x00" +
						strconv.Itoa(s.fset.Position(call.Pos()).Line)))
					s.unknownCalls = append(s.unknownCalls, &unknownCall{
						caller:     caller,
						id:         fmt.Sprintf("go:%s#<unresolved:%x>", caller.packagePath, hash[:8]),
						line:       s.fset.Position(call.Pos()).Line,
						expression: expression,
						dispatch:   dispatchType(call, dispatch),
						confidence: confidence,
					})
				}
				return true
			}
			mapping := make([]int, len(call.Args))
			for i := range call.Args {
				mapping[i] = i
			}
			for _, callee := range candidates {
				local := &localCall{
					caller:     caller,
					callee:     callee,
					call:       call,
					line:       s.fset.Position(call.Pos()).Line,
					expression: formatNode(s.fset, call),
					argMapping: mapping,
					dispatch:   dispatch,
					confidence: confidence,
				}
				s.calls = append(s.calls, local)
				s.callsByCaller[caller.id] = append(s.callsByCaller[caller.id], local)
			}
			return true
		})
	}
}

// resolveCall 调用解析 v2（GO-002）：返回保守候选集合。详见 callresolve.go 头注。
func (s *analysisState) resolveCall(caller *function, call *ast.CallExpr) ([]*function, string, string) {
	switch fun := unwrapCallFun(call).(type) {
	case *ast.Ident:
		if targets := s.functionBindings[caller.id][fun.Name]; len(targets) > 0 {
			return targets, "function_value", "MEDIUM"
		}
		if unique := uniqueFunctions(s.byPackageName[caller.packagePath][fun.Name]); unique != nil {
			return unique, "direct", "HIGH"
		}
		return nil, "unresolved", "LOW"
	case *ast.SelectorExpr:
		receiver, ok := fun.X.(*ast.Ident)
		if !ok {
			// 字段访问链 receiver（`s.repo.FindByID(...)`）：先静态解析字段链
			// 类型，再按方法分派；解析不出保持 unresolved（不猜目标）。
			if chainType := s.selectorChainType(caller, fun.X); chainType != "" {
				return s.resolveMethodByType(caller, chainType, fun.Sel.Name)
			}
			return nil, "unresolved", "LOW"
		}
		if importedPath, imported := caller.parsedFile.imports[receiver.Name]; imported {
			if unique := uniqueFunctions(s.byPackageName[importedPath][fun.Sel.Name]); unique != nil {
				return unique, "direct", "HIGH"
			}
			// 外部包（标准库/三方）函数不在项目索引内：保持 unresolved，交由
			// sink/source 目录与 UNRESOLVED_CALL 记账处理，不猜测目标。
			return nil, "unresolved", "LOW"
		}
		return s.resolveMethodCall(caller, receiver.Name, fun.Sel.Name)
	case *ast.FuncLit:
		// 立即调用的闭包字面量 `func(s string){...}(tainted)`：被调目标即
		// 该闭包合成函数，形参按实参位传播（否则实参污点整体丢失）。
		if closure := s.closuresByNode[fun]; closure != nil {
			return []*function{closure}, "function_value", "MEDIUM"
		}
		return nil, "unresolved", "LOW"
	}
	return nil, "unresolved", "LOW"
}

// selectorChainType 解析 `a.b.c` 字段访问链的静态类型名：
//   - 首段 Ident：receiver 变量（如 `s`，类型取 caller.receiver）、参数、局部变量；
//   - 后续每段：经结构体字段表逐段取字段类型。
//
// 任一段解析失败返回空串（保持 unresolved，不猜测）。
func (s *analysisState) selectorChainType(caller *function, expr ast.Expr) string {
	selector, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	var baseType string
	switch base := selector.X.(type) {
	case *ast.Ident:
		baseType = s.variableTypeName(caller, base.Name)
		if baseType == "" && caller.receiver != "" && base.Name == caller.receiverVar {
			baseType = caller.receiver
		}
	case *ast.SelectorExpr:
		baseType = s.selectorChainType(caller, base)
	}
	if baseType == "" {
		return ""
	}
	return s.structFieldType(caller, baseType, selector.Sel.Name)
}

// typeOfAssignedCall 推断 `name := <call>(...)` / `var name = <call>(...)` 中
// name 的类型：调用唯一解析到项目函数时取其首个返回值类型
// （覆盖 `svc := NewVulnerableService()` 这类构造函数惯用法）。
//
// 环防护：推断过程中解析 RHS 调用可能再次进入本函数（`x := x.M()` 自引用、
// a/b 互引），同名/同函数在飞即返回空串，断开递归环防栈溢出。
func (s *analysisState) typeOfAssignedCall(caller *function, name string) string {
	if caller == nil || caller.decl == nil || caller.decl.Body == nil {
		return ""
	}
	key := caller.id + "#" + name
	if s.varTypeInFlight[key] {
		return ""
	}
	if s.varTypeInFlight == nil {
		s.varTypeInFlight = make(map[string]bool)
	}
	s.varTypeInFlight[key] = true
	defer delete(s.varTypeInFlight, key)
	typeName := ""
	ast.Inspect(caller.decl.Body, func(node ast.Node) bool {
		if typeName != "" {
			return false
		}
		var rhs ast.Expr
		switch stmt := node.(type) {
		case *ast.AssignStmt:
			if len(stmt.Lhs) != 1 || len(stmt.Rhs) != 1 {
				return true
			}
			ident, ok := stmt.Lhs[0].(*ast.Ident)
			if !ok || ident.Name != name {
				return true
			}
			rhs = stmt.Rhs[0]
		case *ast.DeclStmt:
			declaration, ok := stmt.Decl.(*ast.GenDecl)
			if !ok {
				return true
			}
			for _, spec := range declaration.Specs {
				valueSpec, ok := spec.(*ast.ValueSpec)
				if !ok || len(valueSpec.Names) != 1 || len(valueSpec.Values) != 1 {
					continue
				}
				if valueSpec.Names[0].Name == name {
					rhs = valueSpec.Values[0]
				}
			}
			return true
		}
		call, ok := rhs.(*ast.CallExpr)
		if !ok {
			return true
		}
		callees, _, _ := s.resolveCall(caller, call)
		if len(callees) != 1 || callees[0].decl == nil || callees[0].decl.Type.Results == nil ||
			len(callees[0].decl.Type.Results.List) == 0 {
			return true
		}
		typeName = formatNode(token.NewFileSet(), callees[0].decl.Type.Results.List[0].Type)
		return false
	})
	return typeName
}

// resolveMethodCall `x.M(...)`：按 x 的静态类型分派。
//   - 项目接口：全部同名方法为候选（接口方法 → 可能实现，dispatch=interface, LOW）；
//   - 项目具体类型：接收者匹配（值/指针归一）→ method/HIGH；
//   - 外部类型（如 *sql.DB）：项目内无实现 → unresolved（不猜标准库目标）；
//   - 类型未知：先尝试从 `x := 项目函数()` 的返回值类型推断（构造函数惯用法），
//     再退化为本包唯一同名方法 → method/MEDIUM；多个同名（接收者歧义）→
//     全部候选 method_ambiguous/LOW（不再丢边）。
func (s *analysisState) resolveMethodCall(caller *function, receiverName, methodName string) ([]*function, string, string) {
	typeName := s.variableTypeName(caller, receiverName)
	if typeName == "" {
		typeName = s.typeOfAssignedCall(caller, receiverName)
	}
	if typeName != "" {
		return s.resolveMethodByType(caller, typeName, methodName)
	}
	candidates := dedupeFunctions(s.byPackageName[caller.packagePath][methodName])
	if len(candidates) == 1 {
		return candidates, "method", "MEDIUM"
	}
	if len(candidates) > 1 {
		return candidates, "method_ambiguous", "LOW"
	}
	return nil, "unresolved", "LOW"
}

// resolveMethodByType 已知 receiver 静态类型时的方法分派（resolveMethodCall 的
// 类型分支，同时供字段链 receiver 解析复用）。
func (s *analysisState) resolveMethodByType(caller *function, typeName, methodName string) ([]*function, string, string) {
	base := strings.TrimPrefix(typeName, "*")
	if !s.isProjectType(caller, base) {
		return nil, "unresolved", "LOW"
	}
	candidates := dedupeFunctions(s.methodsByName[methodName])
	if s.isProjectInterface(caller, base) {
		if len(candidates) == 0 {
			return nil, "unresolved", "LOW"
		}
		return candidates, "interface", "LOW"
	}
	matched := make([]*function, 0, len(candidates))
	for _, candidate := range candidates {
		if receiverBaseName(candidate.receiver) == base {
			matched = append(matched, candidate)
		}
	}
	if len(matched) == 0 {
		// 直属方法未命中：沿嵌入链找提升方法（`s.Embedded.M()` 经嵌入以 `s.M()` 调用）。
		if promoted := s.promotedMethodCandidates(caller, base, methodName); len(promoted) > 0 {
			if len(promoted) == 1 {
				return promoted, "method", "HIGH"
			}
			return promoted, "method_ambiguous", "LOW"
		}
		return nil, "unresolved", "LOW"
	}
	if len(matched) == 1 {
		return matched, "method", "HIGH"
	}
	return matched, "method", "MEDIUM"
}

func dispatchType(call *ast.CallExpr, fallback string) string {
	if call == nil {
		return defaultString(fallback, "unresolved")
	}
	switch call.Fun.(type) {
	case *ast.Ident:
		return "unresolved"
	case *ast.SelectorExpr:
		return "interface"
	default:
		return "function_value"
	}
}

func mightBeLocalCall(call *ast.CallExpr) bool {
	switch call.Fun.(type) {
	case *ast.Ident, *ast.SelectorExpr:
		return true
	default:
		return false
	}
}

// taintFindings 跨函数污点不动点（GO-004/007）：
//   - paramTaint[callee][index] 为 origin 集合（多来源并存，按键去重）；
//   - returnSummaries[fn][index] 为返回值摘要（GO-004），同轮即可被后续函数消费；
//   - captureTaint[closure][name] 为闭包捕获污点（宿主变量 → 闭包体）；
//   - globalVarTaint[name] 为包级变量污点池（上下文不敏感，只增不杀）；
//   - 迭代至集合不再增长（固定点），finding 每轮以最新状态整体重建。
func (s *analysisState) taintFindings(ctx context.Context) []model.UnifiedFinding {
	paramTaint := make(map[string]map[int]map[string]sourceOrigin)
	returnSummaries := make(map[string]map[int]map[string]sourceOrigin)
	s.returnSummaries = returnSummaries
	s.captureTaint = make(map[string]map[string]map[string]sourceOrigin)
	seenFindings := make(map[string]model.UnifiedFinding)
	changed := true
	for iteration := 0; iteration < len(s.functions)+1 && changed; iteration++ {
		changed = false
		for _, function := range s.functions {
			if err := contextError(ctx); err != nil {
				return mapFindings(seenFindings)
			}
			analysis := s.analyzeFunction(function, paramTaint[function.id])
			for _, finding := range analysis.findings {
				seenFindings[finding.FindingKey] = finding
			}
			for calleeID, indexes := range analysis.propagation {
				if paramTaint[calleeID] == nil {
					paramTaint[calleeID] = make(map[int]map[string]sourceOrigin)
				}
				for index, origins := range indexes {
					if paramTaint[calleeID][index] == nil {
						paramTaint[calleeID][index] = newOriginSet()
					}
					for key, origin := range origins {
						if _, exists := paramTaint[calleeID][index][key]; !exists {
							paramTaint[calleeID][index][key] = origin
							changed = true
						}
					}
				}
			}
			for closureID, captured := range analysis.captureSeeds {
				if s.captureTaint[closureID] == nil {
					s.captureTaint[closureID] = make(map[string]map[string]sourceOrigin)
				}
				for name, origins := range captured {
					if s.captureTaint[closureID][name] == nil {
						s.captureTaint[closureID][name] = newOriginSet()
					}
					for key, origin := range origins {
						if _, exists := s.captureTaint[closureID][name][key]; !exists {
							s.captureTaint[closureID][name][key] = origin
							changed = true
						}
					}
				}
			}
			for name, origins := range analysis.globalWrites {
				if s.globalVarTaint[name] == nil {
					s.globalVarTaint[name] = newOriginSet()
				}
				for key, origin := range origins {
					if _, exists := s.globalVarTaint[name][key]; !exists {
						s.globalVarTaint[name][key] = origin
						changed = true
					}
				}
			}
			if !originIndexSetsEqual(returnSummaries[function.id], analysis.returns) {
				changed = true
			}
			returnSummaries[function.id] = analysis.returns
		}
	}
	return mapFindings(seenFindings)
}

func originIndexSetsEqual(left, right map[int]map[string]sourceOrigin) bool {
	if len(left) != len(right) {
		return false
	}
	for index, origins := range left {
		other, ok := right[index]
		if !ok || len(origins) != len(other) {
			return false
		}
		for key := range origins {
			if _, exists := other[key]; !exists {
				return false
			}
		}
	}
	return true
}

// functionAnalysis 单函数分析产物（污点不动点的本轮输出）。
type functionAnalysis struct {
	findings    []model.UnifiedFinding
	propagation map[string]map[int]map[string]sourceOrigin
	returns     map[int]map[string]sourceOrigin
	// captureSeeds 闭包捕获种子：closureID -> 捕获变量名 -> origins
	//（宿主分析终态中外层闭包可见的污点，下一轮喂给闭包合成函数）。
	captureSeeds map[string]map[string]map[string]sourceOrigin
	// globalWrites 分析终态中包级变量的污点（含子路径提升到基础名）。
	globalWrites map[string]map[string]sourceOrigin
}

// analyzeFunction 函数内污点分析（GO-005/006）：
// access-path 状态 + 分支 copy/join + 循环弱并入 + 返回值摘要。
// 种子来源（按序叠加）：跨函数实参污点 → 入口形参源（gRPC/GraphQL 等）→
// 包级变量污点池 → 闭包捕获污点。
func (s *analysisState) analyzeFunction(function *function, paramOrigins map[int]map[string]sourceOrigin) functionAnalysis {
	taints := make(taintState)
	for index, origins := range paramOrigins {
		if index >= 0 && index < len(function.params) {
			for _, origin := range origins {
				taints.add(function.params[index], origin)
			}
		}
	}
	// 入口形参即污点源（gRPC servicer request / GraphQL resolver 输入）。
	for index, origin := range s.entryParamSources[function.id] {
		if index >= 0 && index < len(function.params) {
			taints.add(function.params[index], origin)
		}
	}
	localDecls := s.localDeclarations(function)
	// 包级变量污点池（保守、上下文不敏感）：函数内被局部同名声明遮蔽的包级
	// 变量不播种，避免把遮蔽写入误并进全局池。播种 origin 一律按 may-taint
	//（possible）呈现——上下文不敏感的"有写即可能脏"，封顶 CANDIDATE。
	for name, origins := range s.globalVarTaint {
		if localDecls[name] {
			continue
		}
		for _, origin := range origins {
			origin.possible = true
			taints.add(name, origin)
		}
	}
	// 闭包捕获污点：闭包合成函数从宿主链的捕获变量获得污点（宿主上一轮终态）。
	if function.synthetic {
		for name, origins := range s.captureTaint[function.id] {
			for _, origin := range origins {
				taints.add(name, origin)
			}
		}
	}
	var findings []model.UnifiedFinding
	analysis := functionAnalysis{
		propagation:  make(map[string]map[int]map[string]sourceOrigin),
		returns:      make(map[int]map[string]sourceOrigin),
		captureSeeds: make(map[string]map[string]map[string]sourceOrigin),
		globalWrites: make(map[string]map[string]sourceOrigin),
	}
	s.walkStatement(function, function.decl.Body, taints, &findings, analysis.propagation, analysis.returns)
	analysis.findings = findings
	// 闭包捕获种子：直接外层为本函数的闭包，按捕获名读取宿主终态污点。
	for closureID, captured := range s.closureCaptures {
		host := s.closureHosts[closureID]
		if host == nil || host.id != function.id {
			continue
		}
		for name := range captured {
			origins := taints.read(name)
			if len(origins) == 0 {
				continue
			}
			if analysis.captureSeeds[closureID] == nil {
				analysis.captureSeeds[closureID] = make(map[string]map[string]sourceOrigin)
			}
			analysis.captureSeeds[closureID][name] = s.withCaptureEvidence(function, name, origins)
		}
	}
	// 包级变量污点终态：基础名（含子路径污染提升）写回全局池（空白标识符不是变量）。
	for path, origins := range taints {
		base, _ := splitAccessBase(path)
		if base == "_" || !s.packageVars[base] || localDecls[base] {
			continue
		}
		if analysis.globalWrites[base] == nil {
			analysis.globalWrites[base] = newOriginSet()
		}
		mergeOriginSet(analysis.globalWrites[base], origins)
	}
	return analysis
}

// withCaptureEvidence 捕获传播标注：depth+1（与实参传播同级计数，maxCallDepth
// 同样约束捕获链），追加 PROPAGATION_CAPTURE 证据步。
func (s *analysisState) withCaptureEvidence(
	host *function,
	name string,
	origins map[string]sourceOrigin,
) map[string]sourceOrigin {
	annotated := newOriginSet()
	for key, origin := range origins {
		if origin.depth >= s.options.maxCallDepth {
			// 深度帽：不再向更深层闭包展开（防嵌套闭包链无限增长）。
			continue
		}
		next := origin
		next.depth = origin.depth + 1
		next.evidence = appendEvidence(next.evidence, model.EvidenceStep{
			Kind: "PROPAGATION_CAPTURE", Role: "PROPAGATION",
			File: host.file, Line: host.startLine, MethodName: host.name,
			MethodSignature: host.signature, LogicalID: host.id,
			Variable:   name,
			TaintState: "TAINTED",
			Description: "污点随闭包捕获变量传播: " + name + "。",
		})
		annotated[key] = next
	}
	return annotated
}

// walkStatement 语句级污点转移。分支/循环语义：
//   - if/else：两侧各自在状态副本上执行，joinStates 合流（单侧 origin → possible）；
//   - for/range：循环体副本执行后 mergeInto 弱并回（只增不杀）；
//   - switch：各 case 独立副本，逐分支合流；无 default 时穿透态参与合流。
func (s *analysisState) walkStatement(
	function *function,
	statement ast.Stmt,
	taints taintState,
	findings *[]model.UnifiedFinding,
	propagation map[string]map[int]map[string]sourceOrigin,
	returns map[int]map[string]sourceOrigin,
) {
	switch node := statement.(type) {
	case *ast.BlockStmt:
		for _, child := range node.List {
			s.walkStatement(function, child, taints, findings, propagation, returns)
		}
	case *ast.AssignStmt:
		s.applyAssignments(function, node, taints, findings, propagation)
	case *ast.DeclStmt:
		declaration, ok := node.Decl.(*ast.GenDecl)
		if !ok {
			return
		}
		for _, spec := range declaration.Specs {
			valueSpec, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for index, name := range valueSpec.Names {
				if index >= len(valueSpec.Values) {
					continue
				}
				if origins := s.expressionOriginSet(function, valueSpec.Values[index], taints); len(origins) > 0 {
					taints.set(name.Name, origins)
				} else {
					taints.kill(name.Name)
				}
				s.inspectCallEffects(function, valueSpec.Values[index], taints, findings, propagation)
			}
		}
	case *ast.ExprStmt:
		s.inspectCallEffects(function, node.X, taints, findings, propagation)
	case *ast.ReturnStmt:
		s.applyReturn(function, node, taints, findings, propagation, returns)
	case *ast.IfStmt:
		if node.Init != nil {
			s.walkStatement(function, node.Init, taints, findings, propagation, returns)
		}
		s.inspectCallEffects(function, node.Cond, taints, findings, propagation)
		thenState := copyState(taints)
		s.walkStatement(function, node.Body, thenState, findings, propagation, returns)
		var elseState taintState
		if node.Else != nil {
			elseState = copyState(taints)
			s.walkStatement(function, node.Else, elseState, findings, propagation, returns)
		} else {
			elseState = copyState(taints)
		}
		replaceState(taints, joinStates(thenState, elseState, causeBranchJoin))
	case *ast.ForStmt:
		if node.Init != nil {
			s.walkStatement(function, node.Init, taints, findings, propagation, returns)
		}
		if node.Cond != nil {
			s.inspectCallEffects(function, node.Cond, taints, findings, propagation)
		}
		if node.Post != nil {
			s.walkStatement(function, node.Post, taints, findings, propagation, returns)
		}
		bodyState := copyState(taints)
		s.walkStatement(function, node.Body, bodyState, findings, propagation, returns)
		mergeInto(taints, bodyState)
	case *ast.RangeStmt:
		s.inspectCallEffects(function, node.X, taints, findings, propagation)
		bodyState := copyState(taints)
		s.walkStatement(function, node.Body, bodyState, findings, propagation, returns)
		mergeInto(taints, bodyState)
	case *ast.SwitchStmt:
		if node.Init != nil {
			s.walkStatement(function, node.Init, taints, findings, propagation, returns)
		}
		if node.Tag != nil {
			s.inspectCallEffects(function, node.Tag, taints, findings, propagation)
		}
		s.walkSwitchBody(function, node.Body, taints, findings, propagation, returns)
	case *ast.TypeSwitchStmt:
		if node.Init != nil {
			s.walkStatement(function, node.Init, taints, findings, propagation, returns)
		}
		s.walkSwitchBody(function, node.Body, taints, findings, propagation, returns)
	case *ast.CaseClause:
		for _, child := range node.Body {
			s.walkStatement(function, child, taints, findings, propagation, returns)
		}
	default:
		// go/defer/select/send/labeled 等语句：只扫描调用效果，不改变污点赋值语义。
		ast.Inspect(statement, func(child ast.Node) bool {
			if call, ok := child.(*ast.CallExpr); ok {
				s.inspectCallEffects(function, call, taints, findings, propagation)
				return false
			}
			return true
		})
	}
}

func (s *analysisState) walkSwitchBody(
	function *function,
	body *ast.BlockStmt,
	taints taintState,
	findings *[]model.UnifiedFinding,
	propagation map[string]map[int]map[string]sourceOrigin,
	returns map[int]map[string]sourceOrigin,
) {
	joined := copyState(taints)
	first := true
	hasDefault := false
	for _, statement := range body.List {
		clause, ok := statement.(*ast.CaseClause)
		if !ok {
			continue
		}
		if clause.List == nil {
			hasDefault = true
		}
		for _, guard := range clause.List {
			s.inspectCallEffects(function, guard, taints, findings, propagation)
		}
		branch := copyState(taints)
		for _, child := range clause.Body {
			s.walkStatement(function, child, branch, findings, propagation, returns)
		}
		if first {
			joined = branch
			first = false
			continue
		}
		joined = joinStates(joined, branch, causeBranchJoin)
	}
	if !first && !hasDefault {
		joined = joinStates(joined, copyState(taints), causeBranchJoin)
	}
	replaceState(taints, joined)
}

// replaceState 原地替换状态内容（保持引用）。
func replaceState(target taintState, source taintState) {
	for path := range target {
		delete(target, path)
	}
	for path, origins := range source {
		target[path] = origins
	}
}

// applyAssignments 赋值语句污点转移（GO-005）：
//   - LHS 支持 Ident / SelectorExpr / IndexExpr 的 access path；
//   - 多值返回 `v, err := f()` 按返回位映射（GO-004）；
//   - 强写覆盖（kill 子路径），RHS 无污点时清除。
func (s *analysisState) applyAssignments(
	function *function,
	node *ast.AssignStmt,
	taints taintState,
	findings *[]model.UnifiedFinding,
	propagation map[string]map[int]map[string]sourceOrigin,
) {
	// 多值返回：len(Lhs) > 1 且 RHS 为单调用。
	if len(node.Lhs) > 1 && len(node.Rhs) == 1 {
		if call, ok := node.Rhs[0].(*ast.CallExpr); ok {
			s.inspectCallEffects(function, call, taints, findings, propagation)
			positioned := s.callReturnOriginSet(function, call, taints, -1)
			// 未解析调用（非项目内函数）无返回值摘要：回退到实参/接收者
			// 透传污点（out, err := cmd.CombinedOutput()），避免误杀链。
			fallback, _ := s.expressionOrigins(function, call, taints)
			for index, left := range node.Lhs {
				path := accessPath(left)
				if path == "" {
					continue
				}
				if origins := positioned[index]; len(origins) > 0 {
					s.setWithReturnEvidence(function, node, index, path, origins, taints)
				} else if len(fallback) > 0 {
					taints.set(path, fallback)
				} else {
					taints.kill(path)
				}
			}
			return
		}
	}
	for index, left := range node.Lhs {
		if index >= len(node.Rhs) {
			break
		}
		right := node.Rhs[index]
		s.inspectCallEffects(function, right, taints, findings, propagation)
		path := accessPath(left)
		if path == "" {
			continue
		}
		// comma-ok 断言的 ok 位（第 2 个左值）是类型判定布尔，不承载数据污点。
		if index > 0 && len(node.Lhs) > 1 {
			if _, isAssert := right.(*ast.TypeAssertExpr); isAssert {
				taints.kill(path)
				continue
			}
		}
		origins := s.expressionOriginSet(function, right, taints)
		if call, ok := right.(*ast.CallExpr); ok && len(origins) > 0 {
			// 仅当污点确实来自被调函数返回值摘要时记 PROPAGATION_RETURN；
			// source 调用/透传实参产生的 origin 不追加该步。
			if positioned := s.callReturnOriginSet(function, call, taints, 0); len(positioned[0]) > 0 {
				origins = s.withReturnEvidence(function, node, 0, positioned[0], call)
			}
		}
		if len(origins) > 0 {
			taints.set(path, origins)
		} else {
			taints.kill(path)
		}
	}
}

// setWithReturnEvidence 多值返回赋值：记录 PROPAGATION_RETURN 证据后写入。
func (s *analysisState) setWithReturnEvidence(
	function *function,
	node *ast.AssignStmt,
	position int,
	path string,
	origins map[string]sourceOrigin,
	taints taintState,
) {
	taints.set(path, s.withReturnEvidence(function, node, position, origins, nil))
}

// withReturnEvidence 为消费返回值的 origin 追加 PROPAGATION_RETURN 步（GO-004）。
func (s *analysisState) withReturnEvidence(
	function *function,
	node *ast.AssignStmt,
	position int,
	origins map[string]sourceOrigin,
	call *ast.CallExpr,
) map[string]sourceOrigin {
	line := s.fset.Position(node.Pos()).Line
	text := ""
	if call != nil {
		text = formatNode(s.fset, call)
	}
	annotated := newOriginSet()
	for key, origin := range origins {
		next := origin
		next.evidence = appendEvidence(next.evidence, model.EvidenceStep{
			Kind: "PROPAGATION_RETURN", Role: "PROPAGATION",
			File: function.file, Line: line, MethodName: function.name,
			MethodSignature: function.signature, LogicalID: function.id,
			Variable:    fmt.Sprintf("return[%d] -> %s", position, nodeTargetName(node, position)),
			TaintState:  "TAINTED",
			Description: "污点随函数返回值传播回调用方: " + defaultString(text, "return"),
		})
		annotated[key] = next
	}
	return annotated
}

func nodeTargetName(node *ast.AssignStmt, position int) string {
	if node == nil || position < 0 || position >= len(node.Lhs) {
		return "value"
	}
	switch left := node.Lhs[position].(type) {
	case *ast.Ident:
		return left.Name
	case *ast.SelectorExpr:
		return formatNode(token.NewFileSet(), left)
	}
	return "value"
}

// applyReturn return 语句：逐返回位收集污点进返回值摘要；bare return 读取命名返回值。
func (s *analysisState) applyReturn(
	function *function,
	node *ast.ReturnStmt,
	taints taintState,
	findings *[]model.UnifiedFinding,
	propagation map[string]map[int]map[string]sourceOrigin,
	returns map[int]map[string]sourceOrigin,
) {
	if len(node.Results) == 0 {
		for index, name := range function.resultParams {
			if name == "" {
				continue
			}
			if origins := taints.read(name); len(origins) > 0 {
				if returns[index] == nil {
					returns[index] = newOriginSet()
				}
				mergeOriginSet(returns[index], origins)
			}
		}
		return
	}
	if len(node.Results) > 1 {
		for index, result := range node.Results {
			s.inspectCallEffects(function, result, taints, findings, propagation)
			if origins := s.expressionOriginSet(function, result, taints); len(origins) > 0 {
				if returns[index] == nil {
					returns[index] = newOriginSet()
				}
				mergeOriginSet(returns[index], origins)
			}
		}
		return
	}
	result := node.Results[0]
	s.inspectCallEffects(function, result, taints, findings, propagation)
	if call, ok := result.(*ast.CallExpr); ok {
		if positioned := s.callReturnOriginSet(function, call, taints, -1); len(positioned) > 0 {
			for index, origins := range positioned {
				if returns[index] == nil {
					returns[index] = newOriginSet()
				}
				mergeOriginSet(returns[index], origins)
			}
			return
		}
	}
	if origins := s.expressionOriginSet(function, result, taints); len(origins) > 0 {
		if returns[0] == nil {
			returns[0] = newOriginSet()
		}
		mergeOriginSet(returns[0], origins)
	}
}

func mergeOriginSet(target, extra map[string]sourceOrigin) {
	for key, origin := range extra {
		target[key] = origin
	}
}

// inspectCallEffects 调用点效果：sink 判定 + 跨函数参数传播 + 未解析记账。
func (s *analysisState) inspectCallEffects(
	function *function,
	expression ast.Expr,
	taints taintState,
	findings *[]model.UnifiedFinding,
	propagation map[string]map[int]map[string]sourceOrigin,
) {
	ast.Inspect(expression, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		// 闭包体内的调用归闭包合成函数分析（宿主上下文的变量状态对闭包不适用）。
		if s.ownedByOtherClosure(function, call.Pos()) {
			return false
		}
		candidates := s.findLocalCalls(function, call)
		resolvedToProjectFunction := len(candidates) == 1
		sinkMatched := false
		for _, currentRule := range s.rules {
			if !isTaintRule(currentRule) {
				continue
			}
			matched, identity := s.matchesSinkCall(function, call, currentRule, resolvedToProjectFunction)
			if !matched {
				continue
			}
			sinkMatched = true
			if finding, ok := s.evaluateSinkCall(function, currentRule, call, taints, identity); ok {
				*findings = append(*findings, finding)
			}
		}
		// 可变对象写入：变更语义方法的实参带污点 → 接收者视为被污染
		//（h.Write(tainted)、buf.WriteString(tainted) 等 hasher/builder 模式，
		// 污点经对象状态流向后续 Sum()/String() 读取）。
		// 仅限已知变更语义方法名（Write/Set/Add 等）；Execute/Get 等业务方法
		// 不触发——否则 svc.Execute(tainted) 会把 svc 污染，再由接收者透传
		// 反向污染返回值，造成自污染误报。包限定调用跳过。
		if selector, ok := unwrapCallFun(call).(*ast.SelectorExpr); ok {
			if receiverIdent, ok := selector.X.(*ast.Ident); ok && !s.isPackageName(function, receiverIdent.Name) {
				if mutationMethodNames[selector.Sel.Name] {
					receiverPath := accessPath(receiverIdent)
					if receiverPath != "" {
						for _, arg := range call.Args {
							if origins := s.expressionOriginSet(function, arg, taints); len(origins) > 0 {
								taints.set(receiverPath, origins)
								break
							}
						}
					}
				}
			}
		}
		// 调研 §10-2：binding 调用（c.ShouldBindJSON(&payload) 族）是 Web 输入源，但污点
		// 此前只随调用返回值（err）走——框架实际把请求体写进指针实参指向的结构体，
		// payload.Name 流到 sink 的链路整体漏判。这里把源 origin 写入 &x 实参的目标变量。
		// WebSocket ReadJSON(&data) 同语义：消息体写进指针指向的对象。
		if origins, ok := s.sourceOriginsForCall(function, call); ok {
			compactCall := strings.ToLower(strings.ReplaceAll(formatNode(s.fset, call), " ", ""))
			if strings.Contains(compactCall, ".bind(") || strings.Contains(compactCall, ".shouldbind") ||
				strings.Contains(compactCall, ".readjson(") {
				for _, arg := range call.Args {
					if unary, isAddr := arg.(*ast.UnaryExpr); isAddr && unary.Op == token.AND {
						if path := accessPath(unary.X); path != "" {
							taints.set(path, origins)
						}
					}
				}
			}
		}
			if len(candidates) > 0 {
				for _, local := range candidates {
					if local.callee.id == function.id {
						continue
					}
					for index, arg := range call.Args {
						origins := s.expressionOriginSet(function, arg, taints)
						if len(origins) == 0 {
							continue
						}
						// 变参形参：第 2+ 个实参不再丢弃，全部绑定到最后一个形参
						//（`func f(args ...string)` 逐个承载污点）。
						bindingIndex := index
						if bindingIndex >= len(local.callee.params) {
							if !local.callee.variadic {
								continue
							}
							bindingIndex = len(local.callee.params) - 1
						}
						propagated := make(map[string]sourceOrigin, len(origins))
						truncated := false
						for _, key := range sortedOriginKeys(origins) {
							origin := origins[key]
							if origin.depth >= s.options.maxCallDepth {
								truncated = true
								continue
							}
							propagated[key] = origin.withPropagation(local, bindingIndex)
						}
					if truncated {
						s.markPartial("GO_MAX_CALL_DEPTH_REACHED",
							fmt.Sprintf("taint propagation stopped at maxCallDepth=%d", s.options.maxCallDepth),
							"TAINT")
						// 断因记账：被截断链上的污点在 caller 内打上 MAX_CALL_DEPTH 标记，
						// 供未命中场景降级为 INCONCLUSIVE（而非误否定）。
						s.tagTaintCause(taints, arg, causeMaxCallDepth)
					}
					if len(propagated) == 0 {
						continue
					}
					if propagation[local.callee.id] == nil {
						propagation[local.callee.id] = make(map[int]map[string]sourceOrigin)
					}
					if propagation[local.callee.id][bindingIndex] == nil {
						propagation[local.callee.id][bindingIndex] = newOriginSet()
					}
					mergeOriginSet(propagation[local.callee.id][bindingIndex], propagated)
				}
			}
		} else if mightBeLocalCall(call) && !sinkMatched {
			// 接口方法/函数值调用：跨函数传播不可达，只记账 UNRESOLVED_CALL，
			// 供未命中场景降级 INCONCLUSIVE。已命中 sink 的调用语义上已被判定，不再记账。
			for _, arg := range call.Args {
				if len(s.expressionOriginSet(function, arg, taints)) > 0 {
					s.tagTaintCause(taints, arg, causeUnresolvedCall)
				}
			}
		}
		return true
	})
}

// isPackageName 判定标识符是否为当前文件的导入包名（包限定调用的"接收者"
// 不是变量，不参与污点读写）。
func (s *analysisState) isPackageName(function *function, name string) bool {
	if function == nil || function.parsedFile == nil {
		return false
	}
	_, isPackage := function.parsedFile.imports[name]
	return isPackage
}

// tagTaintCause 给 caller 内污点变量的 origin 追加断因（拷贝后写回，避免共享底层集合）。
func (s *analysisState) tagTaintCause(taints taintState, arg ast.Expr, cause string) {
	path := accessPath(arg)
	if path == "" {
		if ident, ok := arg.(*ast.Ident); ok {
			path = ident.Name
		} else {
			return
		}
	}
	origins := taints.read(path)
	if len(origins) == 0 {
		return
	}
	updated := newOriginSet()
	for key, origin := range origins {
		origin.bindingCauses = appendCause(append([]string(nil), origin.bindingCauses...), cause)
		updated[key] = origin
	}
	taints[path] = updated
}

func (s *analysisState) findLocalCalls(caller *function, call *ast.CallExpr) []*localCall {
	var matched []*localCall
	seen := make(map[string]bool)
	for _, local := range s.callsByCaller[caller.id] {
		if local.call != call || seen[local.callee.id] {
			continue
		}
		seen[local.callee.id] = true
		matched = append(matched, local)
	}
	return matched
}

// expressionOriginSet 表达式污点读取（集合语义）。
func (s *analysisState) expressionOriginSet(
	function *function,
	expression ast.Expr,
	taints taintState,
) map[string]sourceOrigin {
	origins, _ := s.expressionOrigins(function, expression, taints)
	return origins
}

// expressionOrigins 兼容旧签名：单 origin（取首条，稳定序）。
func (s *analysisState) expressionOrigin(
	function *function,
	expression ast.Expr,
	taints taintState,
) (sourceOrigin, bool) {
	origins := s.expressionOriginSet(function, expression, taints)
	for _, key := range sortedOriginKeys(origins) {
		return origins[key], true
	}
	return sourceOrigin{}, false
}

// expressionOrigins 表达式 → 污点 origin 集合（GO-005 access-path 读语义）。
func (s *analysisState) expressionOrigins(
	function *function,
	expression ast.Expr,
	taints taintState,
) (map[string]sourceOrigin, bool) {
	switch node := expression.(type) {
	case *ast.Ident:
		origins := taints.read(node.Name)
		return origins, len(origins) > 0
	case *ast.CallExpr:
		if sanitized := s.sanitizedOriginsForCall(function, node, taints); sanitized != nil {
			return sanitized, true
		}
		if origins, ok := s.sourceOriginsForCall(function, node); ok {
			return origins, true
		}
		// 本地函数返回值摘要（GO-004）。
		if positioned := s.callReturnOriginSet(function, node, taints, 0); len(positioned[0]) > 0 {
			return positioned[0], true
		}
		// 已解析到项目函数且返回值摘要为空 = 返回值不携带污点（如
		// `svc.Execute(action)` 仅按 action 选择分支返回字面量）——
		// 跳过"实参透传"，避免控制依赖被误当作数据依赖（误报）；
		// 接收者透传仍保留（h.Write(tainted) 后 h.Sum() 的对象状态污点）。
		if len(s.findLocalCalls(function, node)) == 0 {
			// 透传假设（仅限未解析调用）：调用的任一实参带污点 → 返回值视为带污点。
			for _, arg := range node.Args {
				if origins, ok := s.expressionOrigins(function, arg, taints); ok {
					return origins, true
				}
			}
		}
		// 接收者透传：污点对象的方法调用返回值视为带污点
		//（cmd.CombinedOutput()、buf.String() 等无参/实参不污的方法）。
		if selector, ok := node.Fun.(*ast.SelectorExpr); ok {
			if origins, ok := s.expressionOrigins(function, selector.X, taints); ok {
				return origins, true
			}
		}
	case *ast.BinaryExpr:
		if origins, ok := s.expressionOrigins(function, node.X, taints); ok {
			return origins, true
		}
		return s.expressionOrigins(function, node.Y, taints)
	case *ast.ParenExpr:
		return s.expressionOrigins(function, node.X, taints)
	case *ast.StarExpr:
		return s.expressionOrigins(function, node.X, taints)
	case *ast.SelectorExpr:
		if path := accessPath(node); path != "" {
			if origins := taints.read(path); len(origins) > 0 {
				return origins, true
			}
		}
		return s.expressionOrigins(function, node.X, taints)
	case *ast.IndexExpr:
		if path := accessPath(node); path != "" {
			if origins := taints.read(path); len(origins) > 0 {
				return origins, true
			}
		}
		// 容器查找语义：`users[id]` 的键带污点 → 取出的元素视为弱污点
		//（越权/IDOR 场景：用户可控 ID 决定返回谁的数据）。
		if origins, ok := s.expressionOrigins(function, node.Index, taints); ok {
			weakened := newOriginSet()
			for key, origin := range origins {
				origin.possible = true
				weakened[key] = origin
			}
			return weakened, true
		}
		return s.expressionOrigins(function, node.X, taints)
	case *ast.SliceExpr:
		return s.expressionOrigins(function, node.X, taints)
	case *ast.TypeAssertExpr:
		// 类型断言结果继承被断言表达式的污点（`v, ok := x.(T)` 后 v 被当成
		// 干净值会整体断链——websocket/ctx.Value 后接断言是常见读取形态）；
		// comma-ok 的 ok 位是布尔判定，不承载数据污点（applyAssignments 已排除）。
		return s.expressionOrigins(function, node.X, taints)
	case *ast.CompositeLit:
		// 复合字面量：任一元素污点 → 整体弱污点（possible）。
		var collected map[string]sourceOrigin
		for _, element := range node.Elts {
			var value ast.Expr
			switch item := element.(type) {
			case *ast.KeyValueExpr:
				value = item.Value
			default:
				value = item
			}
			if origins, ok := s.expressionOrigins(function, value, taints); ok {
				if collected == nil {
					collected = newOriginSet()
				}
				for key, origin := range origins {
					origin.possible = true
					collected[key] = origin
				}
			}
		}
		return collected, collected != nil
	case *ast.UnaryExpr:
		if node.Op == token.AND || node.Op == token.ARROW {
			return s.expressionOrigins(function, node.X, taints)
		}
	}
	return nil, false
}

// sanitizedOriginsForCall 净化调用：任一实参污点 → 返回带净化标记的 origin 集合。
func (s *analysisState) sanitizedOriginsForCall(
	function *function,
	call *ast.CallExpr,
	taints taintState,
) map[string]sourceOrigin {
	sanitizedRules, sanitizerLabel := s.sanitizedRuleCodesForCall(function, call)
	if len(sanitizedRules) == 0 {
		return nil
	}
	for _, arg := range call.Args {
		if origins, ok := s.expressionOrigins(function, arg, taints); ok {
			line := s.fset.Position(call.Pos()).Line
			callText := formatNode(s.fset, call)
			breakStep := model.EvidenceStep{
				Kind: "TAINT_BREAK", Role: "SANITIZER",
				File: function.file, Line: line, MethodName: function.name,
				MethodSignature: function.signature, LogicalID: function.id,
				Variable: callText, TaintState: "SANITIZED",
				Description: "污点在净化函数处中断: " + callText + "。",
				Attributes: map[string]any{
					"sanitizerPattern": sanitizerLabel,
					"bindingCause":     causeSanitizer,
				},
			}
			sanitized := newOriginSet()
			for key, origin := range origins {
				sanitized[key] = origin.withSanitizers(sanitizedRules, breakStep)
			}
			return sanitized
		}
	}
	return nil
}

// sourceOriginsForCall Source 识别（GO-014 规则隔离）：
//   - 规则声明的 source pattern 命中 → origin.sourceRuleCode = 该规则码，
//     只对本规则生效；
//   - 内置源目录命中 → sourceRuleCode 为空（全局目录，provenance=BUILTIN_CATALOG），
//     对全部规则生效。
func (s *analysisState) sourceOriginsForCall(function *function, call *ast.CallExpr) (map[string]sourceOrigin, bool) {
	ruleCode, matched := s.isSourceCall(function, call)
	if !matched {
		return nil, false
	}
	line := s.fset.Position(call.Pos()).Line
	expression := formatNode(s.fset, call)
	sourceKind := s.classifySource(function, call)
	compact := strings.ToLower(strings.ReplaceAll(expression, " ", ""))
	sourceCategory := classifySourceCategory(compact)
	provenance := "BUILTIN_CATALOG"
	if ruleCode != "" {
		provenance = "RULE_PATTERN"
	}
	origin := sourceOrigin{
		file: function.file, line: line,
		method: function.name, logicalID: function.id,
		variable: expression, role: "SOURCE",
		sourceKind:     sourceKind,
		sourceRuleCode: ruleCode,
		entryNode:      compactOriginEntry(function),
		evidence: []model.EvidenceStep{{
			Sequence: 1, Kind: "TAINT_SOURCE", Role: "SOURCE",
			File: function.file, Line: line, MethodName: function.name,
			MethodSignature: function.signature, LogicalID: function.id,
			Variable: expression, TaintState: "TAINTED",
			Description: "入口/Source: " + expression + "（不可信输入进入 Go 数据流）。",
			Attributes: func() map[string]any {
				attrs := map[string]any{
					"sourceKind":       sourceKind,
					"sourceProvenance": provenance,
				}
				// TODO-138：Web 源细档（header/cookie/param/body/...），非 Web 源不带
				if sourceCategory != "" {
					attrs["sourceCategory"] = sourceCategory
				}
				return attrs
			}(),
		}},
	}
	origins := newOriginSet()
	origins[chainDedupKey(origin)] = origin
	return origins, true
}

// isSourceCall（GO-014）：返回 (命中规则码, 是否命中)。
// 规则码非空 = 某条规则的 source pattern 命中（规则作用域）；空串 = 内置目录命中（全局）。
// 内置目录优先判定：内置 source 是显式全局目录，即使某条规则的 source pattern
// 也同时命中该调用，origin 仍保持全局作用域（sourceRuleCode 为空）——否则一条
// 自定义规则的宽泛 source pattern 会把内置 source"私有化"，导致内置规则
// （如 go-sql-injection）反而丢失污点源。
func (s *analysisState) isSourceCall(function *function, call *ast.CallExpr) (string, bool) {
	text := formatNode(s.fset, call)
	compact := strings.ToLower(strings.ReplaceAll(text, " ", ""))
	for _, indicators := range [][]string{webSourceIndicators, fileUploadSourceIndicators, envSourceIndicators} {
		for _, source := range indicators {
			if strings.Contains(compact, source) {
				return "", true
			}
		}
	}
	// TODO-138：裸请求体读取（io/ioutil.ReadAll(r.Body) 族）是 Web 输入源
	if bodyReadSourceCall(compact) {
		return "", true
	}
	// ctx.Value(key) 的类型证据形态（`ctx.Value(k)`，接收者为 context.Context）：
	// RPC/service 层经 context 传值的取数面；`.context().value(` 文本形态已由
	// 指示器覆盖，这里补非请求派生命名（`ctx`/`c` 等）的形态。
	if s.contextValueCall(function, call) {
		return "", true
	}
	// go-information-leak 规则作用域的敏感数据源（非"不可信输入"，而是
	// "不应离开服务端的内部细节"）：完整堆栈、含内部错误详情的格式化串。
	if strings.Contains(compact, "debug.stack(") {
		return "go-information-leak", true
	}
	if s.sensitiveErrorFormatCall(function, call, compact) {
		return "go-information-leak", true
	}
	for _, currentRule := range s.rules {
		if currentRule.sourcePatternsConfigured &&
			matchesAnyPattern(text, currentRule.sourcePatterns) {
			return currentRule.code, true
		}
	}
	return "", false
}

// contextValueCall `ctx.Value(key)`：接收者静态类型为 context.Context 的取值调用
//（key 形态自选，不做键名白名单——保守视为请求侧数据源）。
func (s *analysisState) contextValueCall(function *function, call *ast.CallExpr) bool {
	selector, ok := unwrapCallFun(call).(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Value" {
		return false
	}
	ident, ok := selector.X.(*ast.Ident)
	if !ok || s.isPackageName(function, ident.Name) {
		return false
	}
	return strings.Contains(s.variableTypeName(function, ident.Name), "context.Context")
}

// sensitiveErrorFormatCall 识别"把内部错误详情拼进字符串"的形态：
// fmt.Sprintf/Errorf/Sprint 的实参含 err，且格式串含 sql/query/stack/panic/
// error/failed 等内部细节关键词。命中即 go-information-leak 的规则级敏感源。
func (s *analysisState) sensitiveErrorFormatCall(function *function, call *ast.CallExpr, compact string) bool {
	selector, ok := unwrapCallFun(call).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	switch selector.Sel.Name {
	case "Sprintf", "Sprint", "Sprintln", "Errorf":
	default:
		return false
	}
	pkg, ok := selector.X.(*ast.Ident)
	if !ok {
		return false
	}
	imported := function.parsedFile.imports[pkg.Name]
	if imported != "fmt" {
		return false
	}
	hasErr := false
	for _, arg := range call.Args[1:] {
		if ident, isIdent := arg.(*ast.Ident); isIdent && ident.Name == "err" {
			hasErr = true
			break
		}
	}
	if !hasErr {
		return false
	}
	for _, keyword := range []string{"sql", "query", "stack", "panic"} {
		if strings.Contains(compact, keyword) {
			return true
		}
	}
	return false
}

// callReturnOriginSet 本地函数调用的返回值摘要（GO-004）。
// position=-1 表示返回全部位置（多值消费场景）；否则取指定位（越界取 0）。
func (s *analysisState) callReturnOriginSet(
	function *function,
	call *ast.CallExpr,
	taints taintState,
	position int,
) map[int]map[string]sourceOrigin {
	candidates := s.findLocalCalls(function, call)
	if len(candidates) == 0 {
		return nil
	}
	result := make(map[int]map[string]sourceOrigin)
	for _, local := range candidates {
		summary := s.returnSummaries[local.callee.id]
		for index, origins := range summary {
			if position >= 0 && index != position {
				continue
			}
			if result[index] == nil {
				result[index] = newOriginSet()
			}
			mergeOriginSet(result[index], origins)
		}
	}
	return result
}

func (origin sourceOrigin) withPropagation(call *localCall, argIndex int) sourceOrigin {
	next := origin
	next.depth = origin.depth + 1
	next.role = "PARAMETER"
	next.file = call.callee.file
	next.line = call.callee.startLine
	next.method = call.callee.name
	next.logicalID = call.callee.id
	next.variable = call.calleeParamName(argIndex)
	next.evidence = appendEvidence(next.evidence, model.EvidenceStep{
		Kind: "PROPAGATION_CALL", Role: "PROPAGATION",
		File: call.caller.file, Line: call.line, MethodName: call.caller.name,
		MethodSignature: call.caller.signature, LogicalID: call.caller.id,
		Variable:    fmt.Sprintf("argument[%d] -> %s", argIndex, next.variable),
		TaintState:  "TAINTED",
		Description: "污点随实参传播: " + call.expression + "。",
		Attributes: map[string]any{
			"calleeLogicalId": call.callee.id,
			"dispatchType":    call.dispatch,
			"confidence":      call.confidence,
		},
	})
	return next
}

// withSanitizers 记录规则级净化标记并追加 TAINT_BREAK 证据步。
func (origin sourceOrigin) withSanitizers(ruleCodes map[string]bool, breakStep model.EvidenceStep) sourceOrigin {
	next := origin
	if len(ruleCodes) == 0 {
		return next
	}
	next.sanitizedRules = make(map[string]bool, len(origin.sanitizedRules)+len(ruleCodes))
	for code, sanitized := range origin.sanitizedRules {
		if sanitized {
			next.sanitizedRules[code] = true
		}
	}
	for code, sanitized := range ruleCodes {
		if sanitized && strings.TrimSpace(code) != "" {
			next.sanitizedRules[code] = true
		}
	}
	next.evidence = appendEvidence(next.evidence, breakStep)
	return next
}

func (origin sourceOrigin) isSanitizedFor(currentRule rule) bool {
	if len(origin.sanitizedRules) == 0 {
		return false
	}
	return origin.sanitizedRules[currentRule.code]
}

// appliesToRule（GO-014）：origin 是否属于当前规则的作用域。
// sourceRuleCode 非空且 ≠ 当前规则 → 该 origin 由其它规则的 source pattern 产生，不参与本规则。
func (origin sourceOrigin) appliesToRule(currentRule rule) bool {
	return origin.sourceRuleCode == "" || origin.sourceRuleCode == currentRule.code
}

func (call *localCall) calleeParamName(index int) string {
	if call != nil && call.callee != nil && index >= 0 && index < len(call.callee.params) {
		return call.callee.params[index]
	}
	return fmt.Sprintf("arg%d", index)
}

// evaluateSinkCall sink 调用点判定：有链到达危险参数位 → 逐链判定 + 聚合；
// 无链但函数内确有污点 → 按未命中场景产出 SANITIZED / INCONCLUSIVE / NOT_REACHABLE；
// 函数内无任何污点 → 不产 finding（避免源识别不足导致误否定）。
func (s *analysisState) evaluateSinkCall(
	function *function,
	currentRule rule,
	call *ast.CallExpr,
	taints taintState,
	sinkIdentity string,
) (model.UnifiedFinding, bool) {
	chains, indexes, policy := s.collectTaintedSinkArguments(function, currentRule, call, taints, sinkIdentity)
	if len(chains) > 0 {
		return s.newTaintFindingV2(function, currentRule, call, chains, indexes, policy), true
	}
	if !s.options.emitNegativeVerdicts || !viableSinkSite(call, indexes) {
		return model.UnifiedFinding{}, false
	}
	// go-xss 收敛：危险参数位全为字面常量或可确定为数值的实参时
	// （fmt.Fprintln(w, "ok")、fmt.Fprintf(w, "status=%d", resp.StatusCode)），
	// 不存在污点载体，连否定判定也不产出。
	if strings.EqualFold(strings.TrimSpace(currentRule.code), "go-xss") &&
		!xssViableSinkArgs(call, indexes) {
		return model.UnifiedFinding{}, false
	}
	origin, causes, verdict, ok := negativeVerdictForRule(currentRule, taints)
	if !ok {
		return model.UnifiedFinding{}, false
	}
	return s.newNegativeTaintFinding(function, currentRule, call, verdict, causes, origin, indexes, policy), true
}

// viableSinkSite 判定该调用点是否是"可行的 sink 位"：至少一个危险参数位真实存在。
// 例如 `r.URL.Query()` 这类无参调用虽名字命中 sink，但无法承载污点，不产任何判定。
func viableSinkSite(call *ast.CallExpr, indexes []int) bool {
	for _, index := range indexes {
		if callArgumentExpr(call, index) != nil {
			return true
		}
	}
	return false
}

// negativeVerdictForRule 未命中场景判定表：
// 污点赋值路径上命中 sanitizer → SANITIZED；受截断/未解析调用影响 → INCONCLUSIVE；
// assumed 源不得产出 NOT_REACHABLE（启发式不得产出权威否定）→ 降级 INCONCLUSIVE；
// 其余 → NOT_REACHABLE（真否定）。
func negativeVerdictForRule(currentRule rule, taints taintState) (sourceOrigin, []string, string, bool) {
	if len(taints) == 0 {
		return sourceOrigin{}, nil, "", false
	}
	type candidate struct {
		path   string
		origin sourceOrigin
	}
	var candidates []candidate
	for _, path := range taints.sortedPaths() {
		for _, key := range sortedOriginKeys(taints[path]) {
			origin := taints[path][key]
			if !origin.appliesToRule(currentRule) {
				continue
			}
			candidates = append(candidates, candidate{path: path, origin: origin})
		}
	}
	if len(candidates) == 0 {
		return sourceOrigin{}, nil, "", false
	}
	for _, item := range candidates {
		if item.origin.isSanitizedFor(currentRule) {
			return item.origin, []string{causeSanitizer}, verdictSanitized, true
		}
	}
	var engineCauses []string
	var engineOrigin sourceOrigin
	foundEngineLimit := false
	for _, item := range candidates {
		for _, cause := range item.origin.bindingCauses {
			if isEngineLimitCause(cause) {
				engineCauses = appendCause(engineCauses, cause)
				if !foundEngineLimit {
					engineOrigin = item.origin
					foundEngineLimit = true
				}
			}
		}
	}
	if foundEngineLimit {
		return engineOrigin, engineCauses, verdictInconclusive, true
	}
	origin := candidates[0].origin
	if origin.isAssumed() {
		return origin, []string{causeSourceUnclassified}, verdictInconclusive, true
	}
	return origin, []string{causeNoTaintAtSink}, verdictNotReachable, true
}

// newTaintFindingV2 聚合 verdict/confidence/chains/scoreBreakdown/evidence（go-deep-ast-taint/2）。
// finding 指纹（GO-010）：规则 + 函数 + 行 + 列 + 调用文本 + 参数位集合 + 链 pathKey 聚合，
// 同一行多个 sink / 多个参数位互不覆盖，且与结果顺序无关。
func (s *analysisState) newTaintFindingV2(
	function *function,
	currentRule rule,
	call *ast.CallExpr,
	chains []taintChain,
	indexes []int,
	policy string,
) model.UnifiedFinding {
	position := s.fset.Position(call.Pos())
	callText := formatNode(s.fset, call)
	// 指纹不含链内容（GO-010 稳定性）：不动点迭代中链集合单调增长，
	// 含 pathKey 的键会让中间态 finding 残留；列 + 调用文本 + 参数位已足以
	// 区分同一行的多个 sink 且与结果顺序无关。
	keyInput := strings.Join([]string{
		currentRule.code, function.id, strconv.Itoa(position.Line), strconv.Itoa(position.Column),
		callText, strings.Join(intLabels(indexes), ","),
	}, "\x00")
	hash := sha256.Sum256([]byte(keyInput))
	findingKey := fmt.Sprintf("go-deep-%x", hash[:12])
	aggregate := aggregateVerdict(chains)
	primary := chains[0]
	for _, chain := range chains {
		if verdictStrength(chain.verdict) > verdictStrength(primary.verdict) {
			primary = chain
		}
	}
	var causes []string
	for _, chain := range chains {
		if chain.origin.isAssumed() {
			causes = appendCause(causes, causeSourceUnclassified)
		}
		if chain.verdict == verdictSanitized {
			causes = appendCause(causes, causeSanitizer)
		}
		for _, cause := range chain.degradeCauses {
			causes = appendCause(causes, cause)
		}
	}
	confidence, breakdown := aggregateConfidence(chains, aggregate, true, causes)
	evidence := taintEvidenceWithSource(primary.origin)
	if primary.origin.role == "PARAMETER" && len(evidence) > 0 {
		attributes := make(map[string]any, len(evidence[0].Attributes)+1)
		for key, value := range evidence[0].Attributes {
			attributes[key] = value
		}
		attributes["sourceProvenance"] = "CROSS_FUNCTION_PARAM"
		evidence[0].Attributes = attributes
	}
	evidence = appendEvidence(evidence, model.EvidenceStep{
		Kind: "TAINT_SINK", Role: "SINK",
		File: function.file, Line: position.Line, MethodName: function.name,
		MethodSignature: function.signature, LogicalID: function.id,
		Variable: fmt.Sprintf("argument[%d]", primary.argIndex), TaintState: "TAINTED",
		Description: fmt.Sprintf("污点到达危险参数位 argument[%d]: %s。", primary.argIndex, callText),
		Attributes: map[string]any{
			"sinkPattern":              sinkPatternLabel(currentRule, call, s.fset),
			"dangerousArgumentPolicy":  policy,
			"dangerousArgumentIndices": indexes,
			"sinkIdentity":             primary.identity,
		},
	})
	snapshots, chainStats := chainSnapshots(chains, function, s.options.maxPaths)
	breakdown["totalChainCount"] = chainStats.totalChainCount
	breakdown["returnedChainCount"] = chainStats.returnedChainCount
	breakdown["chainsTruncated"] = chainStats.truncated
	return model.UnifiedFinding{
		FindingKey: findingKey, ProjectID: s.request.ProjectID, AuditTaskID: s.request.TaskID,
		Engine: "GO_DEEP", EngineVersion: AnalyzerVersion, AlgorithmVersion: "go-deep-ast-taint/3",
		RuleCode: currentRule.code, RuleVersion: s.request.ModelPackVersion,
		Title:          defaultString(currentRule.title, currentRule.code),
		Description:    defaultString(currentRule.description, "Untrusted input reaches a security-sensitive API."),
		Recommendation: recommendationFor(currentRule.code),
		RulePattern:    currentRule.code, Type: defaultString(currentRule.kind, "TAINT"),
		Severity: defaultString(currentRule.severity, "HIGH"), File: function.file, Line: position.Line,
		MethodName: function.name, ProofStatus: aggregate, ConfidenceScore: confidence,
		DegradationReason: joinCauses(causes),
		Evidence:          evidence,
		Chains:            snapshots,
		ScoreBreakdown:    breakdown,
	}
}

// newNegativeTaintFinding 否定/INCONCLUSIVE finding：证据链保留污点现状，
// 由后端落库闸门控制只落证据不落漏洞行。
func (s *analysisState) newNegativeTaintFinding(
	function *function,
	currentRule rule,
	call *ast.CallExpr,
	verdict string,
	causes []string,
	origin sourceOrigin,
	indexes []int,
	policy string,
) model.UnifiedFinding {
	position := s.fset.Position(call.Pos())
	callText := formatNode(s.fset, call)
	// 与正向 finding 同指纹（GO-010）：不动点迭代中同一调用点可能先产出否定
	// 判定、链补全后被正向判定替换，键一致才能正确覆盖。
	keyInput := strings.Join([]string{
		currentRule.code, function.id, strconv.Itoa(position.Line), strconv.Itoa(position.Column),
		callText, strings.Join(intLabels(indexes), ","),
	}, "\x00")
	hash := sha256.Sum256([]byte(keyInput))
	confidence, breakdown := negativeConfidence(verdict, origin, causes)
	evidence := taintEvidenceWithSource(origin)
	endsWithBreak := len(evidence) > 0 && evidence[len(evidence)-1].Kind == "TAINT_BREAK"
	if !endsWithBreak {
		description := map[string]string{
			verdictSanitized:    "污点经净化后未再到达危险参数位。",
			verdictNotReachable: "污点存在于函数内但未进入危险参数位（真否定）。",
			verdictInconclusive: "传播链受引擎局限影响（" + joinCauses(causes) + "），无法判定。",
		}[verdict]
		evidence = appendEvidence(evidence, model.EvidenceStep{
			Kind: "TAINT_BREAK", Role: "SINK",
			File: function.file, Line: position.Line, MethodName: function.name,
			MethodSignature: function.signature, LogicalID: function.id,
			Variable:    callText,
			TaintState:  "BROKEN",
			Description: description,
			Attributes: map[string]any{
				"bindingCause":             causes[0],
				"sinkPattern":              sinkPatternLabel(currentRule, call, s.fset),
				"dangerousArgumentPolicy":  policy,
				"dangerousArgumentIndices": indexes,
			},
		})
	}
	return model.UnifiedFinding{
		FindingKey: fmt.Sprintf("go-deep-%x", hash[:12]),
		ProjectID:  s.request.ProjectID, AuditTaskID: s.request.TaskID,
		Engine: "GO_DEEP", EngineVersion: AnalyzerVersion, AlgorithmVersion: "go-deep-ast-taint/3",
		RuleCode: currentRule.code, RuleVersion: s.request.ModelPackVersion,
		Title:          defaultString(currentRule.title, currentRule.code),
		Description:    defaultString(currentRule.description, "Untrusted input reaches a security-sensitive API."),
		Recommendation: recommendationFor(currentRule.code),
		RulePattern:    currentRule.code, Type: defaultString(currentRule.kind, "TAINT"),
		Severity: defaultString(currentRule.severity, "HIGH"), File: function.file, Line: position.Line,
		MethodName: function.name, ProofStatus: verdict, ConfidenceScore: confidence,
		DegradationReason: joinCauses(causes),
		Evidence:          evidence,
		Chains:            negativeChainSnapshot(verdict, origin, function, causes),
		ScoreBreakdown:    breakdown,
	}
}

// taintEvidenceWithSource 确保证据链以 SOURCE 步开头（防御 origin 证据缺失）。
func taintEvidenceWithSource(origin sourceOrigin) []model.EvidenceStep {
	evidence := append([]model.EvidenceStep(nil), origin.evidence...)
	if len(evidence) == 0 {
		evidence = append(evidence, model.EvidenceStep{
			Kind: "TAINT_SOURCE", Role: origin.role,
			File: origin.file, Line: origin.line, MethodName: origin.method,
			LogicalID: origin.logicalID, Variable: origin.variable,
			TaintState: "TAINTED", Description: "入口/Source: 不可信输入进入数据流。",
		})
	}
	return evidence
}

// sourcePosition 源位置（跨函数传播后 origin.file/line 指向 callee，源位置取首个证据步）。
func (origin sourceOrigin) sourcePosition() (string, int) {
	if len(origin.evidence) > 0 && origin.evidence[0].File != "" {
		return origin.evidence[0].File, origin.evidence[0].Line
	}
	return origin.file, origin.line
}

func sinkPatternLabel(currentRule rule, call *ast.CallExpr, fset *token.FileSet) string {
	if len(currentRule.sinkPatterns) > 0 {
		return currentRule.sinkPatterns[0]
	}
	return formatNode(fset, call)
}

func appendEvidence(existing []model.EvidenceStep, step model.EvidenceStep) []model.EvidenceStep {
	result := make([]model.EvidenceStep, 0, len(existing)+1)
	result = append(result, existing...)
	result = append(result, step)
	for index := range result {
		result[index].Sequence = index + 1
	}
	return result
}

func intLabels(values []int) []string {
	sorted := append([]int(nil), values...)
	sort.Ints(sorted)
	labels := make([]string, 0, len(sorted))
	for _, value := range sorted {
		labels = append(labels, strconv.Itoa(value))
	}
	return labels
}

func (s *analysisState) directPatternFindings(ctx context.Context) []model.UnifiedFinding {
	var results []model.UnifiedFinding
	// 同行同规则去重：一行内多个 AST 节点命中同一规则（如
	// unsafe.String(unsafe.SliceData(b), …)、http.Error(… debug.Stack() …)）
	// 属于同一逻辑问题，按 (规则, 函数, 行) 只保留首个 finding。
	seen := make(map[string]bool)
	add := func(finding model.UnifiedFinding) {
		key := finding.RuleCode + "\x00" + finding.File + "\x00" +
			finding.MethodName + "\x00" + strconv.Itoa(finding.Line)
		if seen[key] {
			return
		}
		seen[key] = true
		results = append(results, finding)
	}
	for _, function := range s.functions {
		if err := contextError(ctx); err != nil {
			return results
		}
		for _, currentRule := range s.rules {
			if line, ok := s.authMiddlewareBypassLine(function, currentRule); ok {
				add(s.newDirectFinding(function, currentRule, function.decl, line, matchKindHeuristic, ""))
			}
			if line, ok := s.raceConditionLine(function, currentRule); ok {
				add(s.newDirectFinding(function, currentRule, function.decl, line, matchKindHeuristic, ""))
			}
			if line, ok := s.goroutineLeakLine(function, currentRule); ok {
				add(s.newDirectFinding(function, currentRule, function.decl, line, matchKindHeuristic, ""))
			}
			if line, ok := s.csrfLine(function, currentRule); ok {
				add(s.newDirectFinding(function, currentRule, function.decl, line, matchKindHeuristic, ""))
			}
			if line, ok := s.idorLine(function, currentRule); ok {
				add(s.newDirectFinding(function, currentRule, function.decl, line, matchKindHeuristic, ""))
			}
		}
		ast.Inspect(function.decl.Body, func(node ast.Node) bool {
			if node != nil && s.ownedByOtherClosure(function, node.Pos()) {
				return false
			}
			switch current := node.(type) {
			case *ast.AssignStmt:
				for index, right := range current.Rhs {
					for _, currentRule := range s.rules {
						if directRuleMatches(currentRule, current, right, s.fset) {
							add(s.newDirectFinding(function, currentRule, right,
								s.fset.Position(current.Rhs[index].Pos()).Line, matchKindStructural, ""))
						}
					}
				}
			case *ast.ValueSpec:
				for _, value := range current.Values {
					for _, currentRule := range s.rules {
						if directRuleMatches(currentRule, current, value, s.fset) {
							add(s.newDirectFinding(function, currentRule, value,
								s.fset.Position(value.Pos()).Line, matchKindStructural, ""))
						}
					}
				}
			case *ast.CallExpr:
				for _, currentRule := range s.rules {
					if matched, identity := s.callPatternRuleMatches(function, currentRule, current); matched {
						add(s.newDirectFinding(function, currentRule, current,
							s.fset.Position(current.Pos()).Line, matchKindHeuristic, identity))
					}
				}
			case *ast.CompositeLit:
				for _, currentRule := range s.rules {
					if compositePatternRuleMatches(currentRule, current) {
						add(s.newDirectFinding(function, currentRule, current,
							s.fset.Position(current.Pos()).Line, matchKindStructural, ""))
					}
				}
			}
			return true
		})
	}
	return results
}

// 直接模式规则的命中方式标注（GO-016）：启发式命中不得与结构化命中混同。
const (
	matchKindHeuristic  = "HEURISTIC"
	matchKindStructural = "AST_STRUCTURAL"
	matchKindQualified  = "QUALIFIED_TYPE"
)

// newDirectFinding 直接模式 finding（GO-010/016）：指纹含列 + 节点文本；
// 启发式命中标注 matchKind=HEURISTIC + degradationReason，不与结构化命中混同。
func (s *analysisState) newDirectFinding(
	function *function,
	currentRule rule,
	node ast.Node,
	line int,
	matchKind string,
	identity string,
) model.UnifiedFinding {
	position := s.fset.Position(node.Pos())
	nodeText := formatNode(s.fset, node)
	hash := sha256.Sum256([]byte(strings.Join([]string{
		currentRule.code, function.id, strconv.Itoa(line), strconv.Itoa(position.Column), nodeText,
	}, "\x00")))
	degradation := ""
	if matchKind == matchKindHeuristic {
		degradation = matchKindHeuristic
	}
	attributes := map[string]any{
		"matchKind": matchKind,
	}
	if identity != "" {
		attributes["qualifiedIdentity"] = identity
	}
	return model.UnifiedFinding{
		FindingKey: fmt.Sprintf("go-deep-%x", hash[:12]),
		ProjectID:  s.request.ProjectID, AuditTaskID: s.request.TaskID,
		Engine: "GO_DEEP", EngineVersion: AnalyzerVersion, AlgorithmVersion: "go-deep-ast-pattern/1",
		RuleCode: currentRule.code, RuleVersion: s.request.ModelPackVersion,
		Title:          defaultString(currentRule.title, currentRule.code),
		Description:    defaultString(currentRule.description, "A security-sensitive Go API pattern was detected."),
		Recommendation: recommendationFor(currentRule.code), RulePattern: currentRule.code,
		Type:     defaultString(currentRule.kind, "SECURITY_PATTERN"),
		Severity: defaultString(currentRule.severity, "MEDIUM"), File: function.file, Line: line,
		MethodName: function.name, ProofStatus: "CANDIDATE", ConfidenceScore: staticVerdictConfidence(verdictCandidate),
		DegradationReason: degradation,
		Evidence: []model.EvidenceStep{{
			Sequence: 1, Kind: "PATTERN", Role: "SINK", File: function.file, Line: line,
			MethodName: function.name, MethodSignature: function.signature, LogicalID: function.id,
			Description: "Matched expression: " + nodeText,
			Attributes:  attributes,
		}},
	}
}

func (s *analysisState) graphNodes() []model.GraphNode {
	nodes := make([]model.GraphNode, 0, len(s.functions)+len(s.unknownCalls))
	for _, function := range s.functions {
		var boundary *model.SourceMethodBoundary
		if function.decl != nil && function.parsedFile != nil && function.syntheticReason == "" {
			qualifiedName := function.name
			if function.receiver != "" {
				qualifiedName = function.receiver + "." + function.name
			}
			boundary = &model.SourceMethodBoundary{
				ContractVersion: 2, File: function.file, MethodName: function.name,
				QualifiedName:    qualifiedName,
				SourceSha256:     function.parsedFile.sourceSha256,
				ByteStart:        s.fset.Position(function.decl.Pos()).Offset,
				ByteEndExclusive: s.fset.Position(function.decl.End()).Offset,
				Parser:           "go/parser", ParserVersion: runtime.Version(), ParseStatus: "PARSED", BodyState: "BODY_PRESENT",
			}
		}
		className := function.packagePath
		if function.receiver != "" {
			className += "." + function.receiver
		}
		nodes = append(nodes, model.GraphNode{
			SourceBoundary: boundary,
			ID:             function.id, LogicalID: function.id, Name: function.name, ClassName: className,
			Signature: function.signature, Language: "go", File: function.file,
			StartLine: function.startLine, EndLine: function.endLine,
			PackageName: function.packagePath, ReceiverType: function.receiver, ModulePath: function.modulePath,
			SyntheticReason: function.syntheticReason,
		})
	}
	for _, call := range s.unknownCalls {
		nodes = append(nodes, model.GraphNode{
			ID: call.id, LogicalID: call.id, Name: "<unresolved>", ClassName: call.caller.packagePath,
			Signature: call.expression, Language: "go", File: call.caller.file,
			StartLine: call.line, EndLine: call.line, PackageName: call.caller.packagePath,
			ModulePath: call.caller.modulePath, SyntheticReason: call.dispatch,
		})
	}
	return nodes
}

func (s *analysisState) graphEdges() []model.GraphEdge {
	edges := make([]model.GraphEdge, 0, len(s.calls)+len(s.unknownCalls))
	for _, call := range s.calls {
		edges = append(edges, model.GraphEdge{
			CallerID: call.caller.id, CalleeID: call.callee.id, Line: call.line,
			CallExpr: call.expression, DispatchType: call.dispatch,
			Confidence: call.confidence, ArgMapping: call.argMapping,
		})
	}
	for _, call := range s.unknownCalls {
		edges = append(edges, model.GraphEdge{
			CallerID: call.caller.id, CalleeID: call.id, Line: call.line,
			CallExpr: call.expression, DispatchType: call.dispatch,
			Confidence: call.confidence,
		})
	}
	return edges
}

func rulesFromRequest(request model.AnalysisRequest) ([]rule, []model.AnalysisWarning) {
	defaultRules := []rule{
		{code: "go-sql-injection", title: "Go SQL injection", severity: "CRITICAL", kind: "SQL_INJECTION"},
		{code: "go-command-injection", title: "Go command injection", severity: "CRITICAL", kind: "COMMAND_INJECTION"},
		{code: "go-path-traversal", title: "Go path traversal", severity: "HIGH", kind: "PATH_TRAVERSAL"},
		{code: "go-ssrf", title: "Go SSRF", severity: "HIGH", kind: "SSRF"},
		{code: "go-xss", title: "Go reflected XSS", severity: "HIGH", kind: "XSS"},
		{code: "go-open-redirect", title: "Go open redirect", severity: "MEDIUM", kind: "OPEN_REDIRECT"},
		{code: "go-insecure-tls", title: "Go insecure TLS", severity: "HIGH", kind: "INSECURE_TLS_CONFIG"},
		{code: "go-hardcoded-credential", title: "Go hardcoded credential", severity: "HIGH", kind: "HARDCODED_CREDENTIALS"},
		{code: "go-weak-crypto", title: "Go weak crypto", severity: "MEDIUM", kind: "INSECURE_ENCRYPTION"},
		{code: "go-weak-random", title: "Go weak randomness", severity: "HIGH", kind: "WEAK_RANDOMNESS"},
		{code: "go-jwt-auth-bypass", title: "Go JWT auth bypass", severity: "HIGH", kind: "JWT_AUTH_BYPASS"},
		{code: "go-auth-middleware-bypass", title: "Go auth middleware bypass", severity: "HIGH", kind: "AUTH_BYPASS"},
		{code: "go-unsafe-usage", title: "Go unsafe pointer usage", severity: "MEDIUM", kind: "UNSAFE_USAGE"},
		{code: "go-race-condition", title: "Go race condition", severity: "MEDIUM", kind: "RACE_CONDITION"},
		{code: "go-goroutine-leak", title: "Go goroutine leak", severity: "MEDIUM", kind: "RESOURCE_LEAK"},
		{code: "go-csrf", title: "Go CSRF", severity: "HIGH", kind: "CSRF"},
		{code: "go-insecure-deserialization", title: "Go insecure deserialization", severity: "HIGH", kind: "UNSAFE_DESERIALIZATION"},
		{code: "go-information-leak", title: "Go information leak", severity: "MEDIUM", kind: "INFORMATION_LEAK"},
		{code: "go-template-injection", title: "Go template injection", severity: "HIGH", kind: "TEMPLATE_INJECTION"},
		{code: "go-idor", title: "Go IDOR", severity: "HIGH", kind: "IDOR"},
	}
	pack, ok := request.AnalyzerOptions["rulePack"].(map[string]any)
	if !ok {
		return defaultRules, nil
	}
	rawRules, ok := pack["rules"].([]any)
	if !ok {
		return defaultRules, nil
	}
	var selected []rule
	var warnings []model.AnalysisWarning
	for _, raw := range rawRules {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		code, _ := entry["ruleCode"].(string)
		if strings.TrimSpace(code) == "" {
			continue
		}
		sourcePatterns, sourceConfigured, sourceWarnings :=
			readRulePatterns(code, "sourcePatterns", entry["sourcePatterns"])
		sinkPatterns, sinkConfigured, sinkWarnings :=
			readRulePatterns(code, "sinkPatterns", entry["sinkPatterns"])
		sanitizerPatterns, sanitizerConfigured, sanitizerWarnings :=
			readRulePatterns(code, "sanitizerPatterns", entry["sanitizerPatterns"])
		warnings = append(warnings, sourceWarnings...)
		warnings = append(warnings, sinkWarnings...)
		warnings = append(warnings, sanitizerWarnings...)
		kind := stringValue(entry["type"])
		if strings.TrimSpace(kind) == "" {
			kind = stringValue(entry["kind"])
		}
		options, _ := entry["options"].(map[string]any)
		current := rule{
			code: code, title: stringValue(entry["name"]), description: stringValue(entry["description"]),
			severity:                    stringValue(entry["severity"]),
			kind:                        kind,
			sourcePatterns:              sourcePatterns,
			sinkPatterns:                sinkPatterns,
			sanitizerPatterns:           sanitizerPatterns,
			sinkArgumentIndexes:         intListValue(options["sinkArgumentIndices"]),
			sourcePatternsConfigured:    sourceConfigured,
			sinkPatternsConfigured:      sinkConfigured,
			sanitizerPatternsConfigured: sanitizerConfigured,
		}
		if !current.sinkPatternsConfigured && !isBuiltinRule(current.code) {
			warnings = append(warnings, warning(
				"GO_RULE_NOT_EXECUTABLE",
				fmt.Sprintf("rule %s has no sink patterns and is not a builtin detector; it cannot produce findings",
					current.code),
				"RULE_PACK", "WARNING"))
		}
		// 后端 GoDeepRulePackService 对无默认 Sink 的规则写入占位 sink（内容 = 规则键本身），
		// 仅为保持 sink 列表非空的历史行为。对内建规则而言这不是真实的 sink 限定：
		// 还原为未配置，让 matchesSinkCall 落到内建污点/AST 匹配（否则 go-information-leak、
		// go-idor 等新增内建检测器经 rulePack 下发后永不命中）。
		if isBuiltinRule(current.code) && len(current.sinkPatterns) == 1 &&
			strings.EqualFold(strings.TrimSpace(current.sinkPatterns[0]), current.code) {
			current.sinkPatterns = nil
			current.sinkPatternsConfigured = false
		}
		selected = append(selected, current)
	}
	if len(selected) == 0 {
		return defaultRules, warnings
	}
	return selected, warnings
}

func readRulePatterns(ruleCode, field string, raw any) ([]string, bool, []model.AnalysisWarning) {
	if raw == nil {
		return nil, false, nil
	}
	values := make([]string, 0)
	switch current := raw.(type) {
	case string:
		values = append(values, current)
	case []string:
		values = append(values, current...)
	case []any:
		for _, item := range current {
			if text, ok := item.(string); ok {
				values = append(values, text)
			} else if item != nil {
				values = append(values, fmt.Sprint(item))
			}
		}
	default:
		values = append(values, fmt.Sprint(current))
	}
	configured := false
	patterns := make([]string, 0, len(values))
	var warnings []model.AnalysisWarning
	for _, value := range values {
		pattern := strings.TrimSpace(value)
		if pattern == "" {
			continue
		}
		configured = true
		if _, err := regexp.Compile(pattern); err != nil {
			warnings = append(warnings, warning(
				"GO_RULE_PATTERN_INVALID",
				fmt.Sprintf("invalid %s pattern for rule %s: %v", field, ruleCode, err),
				"RULE_PACK", "WARNING"))
			continue
		}
		patterns = append(patterns, pattern)
	}
	return patterns, configured, warnings
}

func isTaintRule(current rule) bool {
	return current.sinkPatternsConfigured || len(current.sinkPatterns) > 0 ||
		isBuiltinTaintRule(current.code)
}

// sinkIdentity sink 身份的确认级别（GO-011）：
//   - RULE_PATTERN：规则显式声明 sink pattern（规则作者确认身份）；
//   - QUALIFIED：调用为包限定形态（如 http.Get），包路径可证；
//   - RECEIVER_TYPED：接收者静态类型命中目录声明（如 *sql.DB 的 .Query）；
//   - TEXTUAL：仅调用文本子串命中（同名自定义 API 可能误命中，降级记录）。
const (
	sinkIdentityRulePattern   = "RULE_PATTERN"
	sinkIdentityQualified     = "QUALIFIED"
	sinkIdentityReceiverTyped = "RECEIVER_TYPED"
	sinkIdentityTextual       = "TEXTUAL"
)

// sinkIdentityVerified 身份是否可证（决定 TEXTUAL_MATCH 降级）。
func sinkIdentityVerified(identity string) bool {
	switch identity {
	case sinkIdentityRulePattern, sinkIdentityQualified, sinkIdentityReceiverTyped:
		return true
	}
	return false
}

// matchesSinkCall sink 匹配 + 身份级别判定（GO-011）：
// 已唯一解析到项目函数的调用不再按内置文本 sink 匹配（真实 callee 已知，
// 其函数体内的真实 sink 会另行判定），消除自定义同名 API 误报。
// 身份级别：规则显式 pattern > 包限定（http.Get）/接收者类型命中目录（*sql.DB.Query）
// > 纯文本子串（TEXTUAL，记降级）。
func (s *analysisState) matchesSinkCall(
	caller *function,
	call *ast.CallExpr,
	currentRule rule,
	resolvedToProjectFunction bool,
) (bool, string) {
	if strings.EqualFold(strings.TrimSpace(currentRule.code), "go-open-redirect") &&
		s.safeRedirectGuard(caller, call) {
		return false, ""
	}
	if strings.EqualFold(strings.TrimSpace(currentRule.code), "go-path-traversal") &&
		s.pathWithinBaseGuard(caller, call) {
		return false, ""
	}
	if currentRule.sinkPatternsConfigured {
		if matchesAnyPattern(formatNode(s.fset, call), currentRule.sinkPatterns) {
			return true, sinkIdentityRulePattern
		}
		// 内建污点规则：显式 pattern 未命中时回落内建匹配（并集而非替代）。
		// 后端目录默认 sink 正则是对内建检测器的描述性近似（如 go-xss 只有
		// fmt.Fprint*），若严格替代会把内建覆盖的 sink 形态（w.Write 等）静默丢掉；
		// 内建匹配自带接收者类型守卫（.write([]byte( 仅认 http.ResponseWriter），
		// 精度优于纯正则。非内建规则仍严格按显式 pattern 判定。
		if !isBuiltinTaintRule(currentRule.code) {
			return false, ""
		}
	}
	if !isBuiltinTaintRule(currentRule.code) {
		return false, ""
	}
	if resolvedToProjectFunction {
		return false, ""
	}
	text := strings.ToLower(strings.ReplaceAll(formatNode(s.fset, call), " ", ""))
	if !builtinSinkTextMatches(currentRule.code, call, text) {
		return false, ""
	}
	// `.write([]byte(…))` 形态的 sink 仅认定 http.ResponseWriter 接收者：
	// hasher.Write / buffer.Write 等同名调用不承载 HTTP 响应语义，直接排除。
	if strings.Contains(text, ".write([]byte(") &&
		(strings.EqualFold(strings.TrimSpace(currentRule.code), "go-xss") ||
			strings.EqualFold(strings.TrimSpace(currentRule.code), "go-information-leak")) {
		receiverType := strings.TrimPrefix(s.receiverTypeName(caller, call), "*")
		if receiverType != "http.ResponseWriter" {
			return false, ""
		}
	}
	return true, s.builtinSinkIdentity(caller, call)
}

// builtinSinkTextMatches 内置污点规则的调用文本匹配（判定是否命中 sink）。
func builtinSinkTextMatches(ruleCode string, call *ast.CallExpr, loweredText string) bool {
	switch strings.ToLower(strings.TrimSpace(ruleCode)) {
	case "go-sql-injection":
		name, selector := callName(call)
		if !selector {
			return false
		}
		return name == "query" || name == "querycontext" ||
			name == "queryrow" || name == "queryrowcontext" ||
			name == "exec" || name == "execcontext"
	case "go-command-injection":
		return strings.Contains(loweredText, "exec.command(") || strings.Contains(loweredText, "exec.commandcontext(")
	case "go-path-traversal":
		return strings.Contains(loweredText, "os.readfile(") || strings.Contains(loweredText, "os.open(") ||
			strings.Contains(loweredText, "os.writefile(") || strings.Contains(loweredText, "os.create(") ||
			strings.Contains(loweredText, "os.openfile(") || strings.Contains(loweredText, "os.stat(") ||
			strings.Contains(loweredText, "os.lstat(") || strings.Contains(loweredText, "http.servefile(")
	case "go-ssrf":
		return strings.Contains(loweredText, "http.get(") || strings.Contains(loweredText, "http.post(") ||
			strings.Contains(loweredText, "http.postform(") || strings.Contains(loweredText, "http.newrequest(") ||
			strings.Contains(loweredText, "http.newrequestwithcontext(") || strings.HasSuffix(loweredText, ".do()") ||
			strings.Contains(loweredText, ".do(")
	case "go-xss":
		return strings.Contains(loweredText, "fmt.fprintf(") || strings.Contains(loweredText, "fmt.fprint(") ||
			strings.Contains(loweredText, "fmt.fprintln(") ||
			// w.Write([]byte(…)) 直写响应：分层代码（handler 委托 service 返回值渲染）
			// 的常见 sink 形态；限定内联 []byte 转换以避开 w.Write(data) 文件回显等噪声。
			strings.Contains(loweredText, ".write([]byte(")
	case "go-information-leak":
		// 敏感数据（环境变量/堆栈/内部错误详情）写出到 HTTP 响应。
		// 注：http.Error 直出形态由既有 informationLeakCall 模式分支覆盖，
		// 这里不重复纳入（否则每个参数校验 http.Error 都产出否定判定噪声）。
		return strings.Contains(loweredText, ".write([]byte(") ||
			strings.Contains(loweredText, "fmt.fprintf(") || strings.Contains(loweredText, "fmt.fprint(") ||
			strings.Contains(loweredText, "fmt.fprintln(")
	case "go-idor":
		// 污点参数（用户可控 ID 查得的对象）携带敏感字段被序列化进响应体。
		return strings.Contains(loweredText, "fmt.sprintf(") && hasSensitiveFieldArg(call)
	case "go-open-redirect":
		return strings.Contains(loweredText, "http.redirect(")
	default:
		return false
	}
}

// builtinSinkIdentity 内置污点检测器的 sink 身份级别：
// 包限定（`http.Get`）或接收者静态类型命中目录声明（*sql.DB 的 .Query）→ QUALIFIED，
// 否则 TEXTUAL（同名自定义 API 可能误命中，链判定降级并记录 TEXTUAL_MATCH）。
func (s *analysisState) builtinSinkIdentity(caller *function, call *ast.CallExpr) string {
	selector, ok := unwrapCallFun(call).(*ast.SelectorExpr)
	if !ok {
		return sinkIdentityTextual
	}
	if receiver, ok := selector.X.(*ast.Ident); ok {
		if _, imported := caller.parsedFile.imports[receiver.Name]; imported {
			return sinkIdentityQualified
		}
	}
	if typeName := s.receiverTypeName(caller, call); typeName != "" {
		base := strings.TrimPrefix(typeName, "*")
		if entry, ok := s.sinkCatalog.receiverEntry(strings.ToLower(selector.Sel.Name)); ok {
			if entry.matchesReceiver(base) {
				return sinkIdentityReceiverTyped
			}
		}
	}
	return sinkIdentityTextual
}

func callName(call *ast.CallExpr) (string, bool) {
	if call == nil {
		return "", false
	}
	switch fun := unwrapCallFun(call).(type) {
	case *ast.Ident:
		return strings.ToLower(fun.Name), false
	case *ast.SelectorExpr:
		return strings.ToLower(fun.Sel.Name), true
	default:
		return "", false
	}
}

// sensitiveFieldNames 响应序列化场景下的敏感字段名（小写），供 go-idor 判定
// "用户可控 ID 查得对象的敏感字段被直接序列化返回"。
var sensitiveFieldNames = map[string]bool{
	"ssn": true, "password": true, "passwd": true, "secret": true,
	"token": true, "apikey": true, "api_key": true, "creditcard": true,
	"cardnumber": true, "idcard": true, "privatekey": true, "private_key": true,
}

// mutationMethodNames 具有"写入/变更接收者状态"语义的方法名。
// 仅这些方法调用会把实参污点转移到接收者（h.Write(tainted) → h 被污染），
// 业务方法（Execute/Get/Find/Query 等）不做此假设，避免接收者自污染。
var mutationMethodNames = map[string]bool{
	"Write": true, "WriteString": true, "WriteByte": true, "WriteRune": true,
	"WriteTo": true, "ReadFrom": true,
	"Add": true, "Set": true, "Put": true, "Append": true,
	"Insert": true, "Update": true, "Delete": true, "Remove": true,
	"Push": true, "Pop": true, "Enqueue": true, "Reset": true,
	"Clear": true, "Fill": true, "Copy": true, "Encode": true,
}

// hasSensitiveFieldArg 调用实参中含敏感字段读取（如 user.SSN）。
func hasSensitiveFieldArg(call *ast.CallExpr) bool {
	if call == nil {
		return false
	}
	found := false
	for _, arg := range call.Args {
		ast.Inspect(arg, func(node ast.Node) bool {
			if found {
				return false
			}
			selector, ok := node.(*ast.SelectorExpr)
			if ok && sensitiveFieldNames[strings.ToLower(selector.Sel.Name)] {
				found = true
				return false
			}
			return true
		})
		if found {
			return true
		}
	}
	return found
}

func intListValue(raw any) []int {
	switch value := raw.(type) {
	case []int:
		return append([]int(nil), value...)
	case []any:
		result := make([]int, 0, len(value))
		for _, item := range value {
			switch current := item.(type) {
			case int:
				result = append(result, current)
			case int64:
				result = append(result, int(current))
			case float64:
				result = append(result, int(current))
			case json.Number:
				if parsed, err := strconv.Atoi(current.String()); err == nil {
					result = append(result, parsed)
				}
			case string:
				if parsed, err := strconv.Atoi(strings.TrimSpace(current)); err == nil {
					result = append(result, parsed)
				}
			}
		}
		return result
	default:
		return nil
	}
}

func matchesAnyPattern(text string, patterns []string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	compact := strings.ReplaceAll(text, " ", "")
	for _, pattern := range patterns {
		compiled, err := regexp.Compile("(?i:" + pattern + ")")
		if err != nil {
			continue
		}
		if compiled.MatchString(text) || (compact != text && compiled.MatchString(compact)) {
			return true
		}
	}
	return false
}

// webSourceIndicators / fileUploadSourceIndicators / envSourceIndicators
// 内置源指示器（调用文本小写去空格子串），同时服务 isSourceCall 与 sourceKind 分类。
// TODO-187：echo（.queryparam(/.queryparams()）与 beego（.getstring(/.getstrings(/.input().query()）
// 框架取参形态补齐——多语言框架基准首跑实证两框架源识别为零。
var webSourceIndicators = []string{
	// TODO-204/G1+G3：r.Form/r.PostForm 字段直读方法形态（.form.get(/.postform.get(）；
	// 索引形态 r.Form["k"] 是 Subscript 表达式——isSourceCall 只覆盖 CallExpr，索引直读
	// 需表达式级源识别（登记遗留）；自定义 Form 结构体撞车面由 G3 签名证据降档保护
	".url.query().get(", ".form.get(", ".postform.get(", ".formvalue(", ".postformvalue(", ".pathvalue(",
	".header.get(", ".cookie(", ".query(", ".defaultquery(", ".param(",
	".postform(", ".getheader(", ".bind(", ".shouldbind", ".bindjson(",
	".queryparam(", ".queryparams(", ".getstring(", ".getstrings(",
	".input().query(", ".input().get(",
	// WebSocket 消息读取（gorilla ReadMessage/ReadJSON 族）：升级后的连接消息
	// 是攻击者可控输入面，与 HTTP 参数同档。
	".readmessage(", ".readjson(",
	// 请求上下文取值（r.Context().Value(key)）：中间件经 context 注入的请求侧
	// 数据（token/user 等）回流读取，归属 Web 输入面。
	".context().value(",
}

var fileUploadSourceIndicators = []string{
	".formfile(",
}

var envSourceIndicators = []string{
	"os.getenv(", "os.lookupenv(",
}

var rpcSourceIndicators = []string{
	"grpc.", ".unaryhandler", "rpc.server", "rpc.method",
}

var mqSourceIndicators = []string{
	"kafka.", "sarama.", "nats.", "amqp.", "rabbitmq",
}

var scheduledSourceIndicators = []string{
	"cron.", "robfig/cron", "time.newticker(",
}

var deserializationSourceIndicators = []string{
	"json.unmarshal(", "xml.unmarshal(", "gob.newdecoder(", "json.decode(",
}

// bodyReadSourceCall 裸请求体读取（TODO-138）：io.ReadAll(r.Body)/ioutil.ReadAll(req.Body)
// 族——readall( 与 .body 同时出现视为请求体 Web 输入源（此前裸 body 流读完全漏判）。
func bodyReadSourceCall(compact string) bool {
	return strings.Contains(compact, "readall(") && strings.Contains(compact, ".body")
}

// classifySourceCategory TODO-138：Web 源细档类别（与 Java TaintSource.SourceType 对齐：
// HTTP_PARAMETER/HTTP_BODY/HTTP_HEADER/COOKIE/PATH_VARIABLE/FILE_UPLOAD）。
// header/cookie 与参数/请求体同为攻击者可控输入面；非 Web 源返回空串（细档仅对 Web 输入面有意义）。
func classifySourceCategory(compact string) string {
	switch {
	case strings.Contains(compact, ".header.get(") || strings.Contains(compact, ".getheader("):
		return "HTTP_HEADER"
	case strings.Contains(compact, ".cookie("):
		return "COOKIE"
	case strings.Contains(compact, ".pathvalue("):
		return "PATH_VARIABLE"
	case strings.Contains(compact, ".formfile(") || strings.Contains(compact, "multipart."):
		return "FILE_UPLOAD"
	case strings.Contains(compact, ".bind(") || strings.Contains(compact, ".shouldbind") || bodyReadSourceCall(compact):
		return "HTTP_BODY"
	}
	for _, indicator := range []string{".url.query().get(", ".query(", ".defaultquery(", ".param(",
		".formvalue(", ".form.get(", ".postform.get(", ".postformvalue(", ".postform("} {
		if strings.Contains(compact, indicator) {
			return "HTTP_PARAMETER"
		}
	}
	return ""
}

// classifySource 源产生处的 sourceKind 分类（设计 §3.2 taxonomy）：
// 具体调用形态优先于函数签名兜底；跨函数传播继承源头的 sourceKind。
// 无法识别时 UNKNOWN（基础分 20），禁止把未知入口抬成 Web 50。
func (s *analysisState) classifySource(function *function, call *ast.CallExpr) string {
	compact := strings.ToLower(strings.ReplaceAll(formatNode(s.fset, call), " ", ""))
	for _, indicator := range fileUploadSourceIndicators {
		if strings.Contains(compact, indicator) {
			return sourceKindFileUpload
		}
	}
	if strings.Contains(compact, "multipart.") {
		return sourceKindFileUpload
	}
	// TODO-138：裸请求体读取归 Web 入口档（gapCredit 同样适用）
	if bodyReadSourceCall(compact) {
		return sourceKindWebRequest
	}
	for _, indicator := range deserializationSourceIndicators {
		if strings.Contains(compact, indicator) {
			return sourceKindDeserialization
		}
	}
	for _, indicator := range envSourceIndicators {
		if strings.Contains(compact, indicator) {
			return sourceKindEnvConfig
		}
	}
	for _, indicator := range mqSourceIndicators {
		if strings.Contains(compact, indicator) {
			return sourceKindMq
		}
	}
	for _, indicator := range rpcSourceIndicators {
		if strings.Contains(compact, indicator) {
			return sourceKindRpc
		}
	}
	for _, indicator := range scheduledSourceIndicators {
		if strings.Contains(compact, indicator) {
			return sourceKindScheduled
		}
	}
	for _, indicator := range webSourceIndicators {
		if strings.Contains(compact, indicator) {
			// TODO-204/G3 receiver 证据约束：指示器命中但函数无 Web 上下文形参（.query( 撞
			// ORM 查询包装/自定义 Form 结构体）→ 降 UNKNOWN(20) 不删源——召回由 isSourceCall
			// 无条件保，档位由签名证据保（与 hasWebHandlerSignature 兜底同源判定）；
			// 路由注册入口（8a）即使签名缺 http.Request 形参也按 Web 入口档。
			if hasWebHandlerSignature(function) || s.entryFunctions[function.id] {
				return sourceKindWebRequest
			}
			return sourceKindUnknown
		}
	}
	if hasWebHandlerSignature(function) || s.entryFunctions[function.id] {
		return sourceKindWebRequest
	}
	return sourceKindUnknown
}

// hasWebHandlerSignature 当前函数签名含 Web 框架请求上下文形参。
func hasWebHandlerSignature(function *function) bool {
	if function == nil {
		return false
	}
	// TODO-204/G2：beego（*context.Context 带指针形态——与标准库 context.Context 无指针用法
	// 区分）与 fasthttp（*fasthttp.RequestCtx）扩容；beego 2.x 的 web.Context 别名形态同族
	for _, marker := range []string{"http.Request", "gin.Context", "echo.Context", "fiber.Ctx",
		"*context.Context", "fasthttp.RequestCtx", "web.Context"} {
		if strings.Contains(function.signature, marker) {
			return true
		}
	}
	return false
}

// sanitizedRuleCodesForCall 净化命中口径（GO-013）= 内置目录（包限定名，作用于全部
// 污点规则）∪ 规则 sanitizerPatterns 正则（仅本规则）。返回规则码集合与命中标签。
func (s *analysisState) sanitizedRuleCodesForCall(caller *function, call *ast.CallExpr) (map[string]bool, string) {
	text := formatNode(s.fset, call)
	matches := make(map[string]bool)
	label := ""
	for _, currentRule := range s.rules {
		if currentRule.sanitizerPatternsConfigured &&
			matchesAnyPattern(text, currentRule.sanitizerPatterns) {
			matches[currentRule.code] = true
			if label == "" && len(currentRule.sanitizerPatterns) > 0 {
				label = currentRule.sanitizerPatterns[0]
			}
		}
	}
	if name := s.sanitizers.match(caller, call); name != "" {
		for _, currentRule := range s.rules {
			if isTaintRule(currentRule) && sanitizerAppliesToRule(name, currentRule.code) {
				matches[currentRule.code] = true
			}
		}
		label = "catalog:" + name
	}
	// 纯十六进制/指针格式化（fmt.Sprintf("%x", …)、fmt.Errorf 同形态）：
	// 输出字符集为 [0-9a-fA-F] 或指针地址，不可能携带 HTML/JS 标记，
	// 仅对 go-xss 构成净化（其它规则语义不同，不标记）。
	if hexEncodedFormatCall(caller, call) {
		for _, currentRule := range s.rules {
			if isTaintRule(currentRule) &&
				strings.EqualFold(strings.TrimSpace(currentRule.code), "go-xss") {
				matches[currentRule.code] = true
				if label == "" {
					label = "hex-encode:%x"
				}
			}
		}
	}
	return matches, label
}

// sanitizerAppliesToRule 净化器 → 规则的适用性：strconv 数值强转把字符串变成
// 数值，对注入/XSS 类规则是净化；但越权（go-idor）语义下"数值 ID 同样用户可控"，
// 不构成净化，否则 ?user_id=2 经 Atoi 后污点被误杀、IDOR 漏报。
func sanitizerAppliesToRule(sanitizerName, ruleCode string) bool {
	if strings.EqualFold(strings.TrimSpace(ruleCode), "go-idor") {
		switch strings.TrimPrefix(sanitizerName, "catalog:") {
		case "strconv.Atoi", "strconv.ParseInt", "strconv.ParseUint",
			"strconv.ParseFloat", "strconv.ParseBool":
			return false
		}
	}
	return true
}

func directRuleMatches(current rule, node ast.Node, expression ast.Expr, fset *token.FileSet) bool {
	code := strings.ToLower(strings.TrimSpace(current.code))
	if code == "go-insecure-tls" {
		assign, ok := node.(*ast.AssignStmt)
		if !ok {
			return false
		}
		for index, left := range assign.Lhs {
			selector, selectorOK := left.(*ast.SelectorExpr)
			value, valueOK := expression.(*ast.Ident)
			if selectorOK && valueOK && index < len(assign.Rhs) &&
				selector.Sel.Name == "InsecureSkipVerify" && value.Name == "true" {
				return true
			}
		}
	}
	if code == "go-hardcoded-credential" {
		literal, literalOK := expression.(*ast.BasicLit)
		if !literalOK || literal.Kind != token.STRING || len(strings.Trim(literal.Value, `"`)) < 8 {
			return false
		}
		switch declaration := node.(type) {
		case *ast.ValueSpec:
			for _, name := range declaration.Names {
				if credentialName.MatchString(name.Name) {
					return true
				}
			}
		case *ast.AssignStmt:
			for _, left := range declaration.Lhs {
				if name, ok := left.(*ast.Ident); ok && credentialName.MatchString(name.Name) {
					return true
				}
			}
		}
	}
	return false
}

// callPatternRuleMatches 直接调用模式规则（GO-016）：按导入路径限定匹配，
// math/rand 与 crypto/rand、自定义同名包函数不再混同；命中仍标注 HEURISTIC
// （调用命中 ≠ 安全语义验证）。
func (s *analysisState) callPatternRuleMatches(caller *function, current rule, call *ast.CallExpr) (bool, string) {
	code := strings.ToLower(strings.TrimSpace(current.code))
	qualified, simple := s.qualifiedCallName(caller, call)
	switch code {
	case "go-jwt-auth-bypass":
		if qualified == "" {
			return false, ""
		}
		return strings.HasSuffix(qualified, "/jwt.Parse") ||
			strings.HasSuffix(qualified, "/jwt.ParseWithClaims") ||
			strings.HasSuffix(qualified, "/jwt/v4.Parse") ||
			strings.HasSuffix(qualified, "/jwt/v4.ParseWithClaims") ||
			strings.HasSuffix(qualified, "/jwt/v5.Parse") ||
			strings.HasSuffix(qualified, "/jwt/v5.ParseWithClaims") ||
			qualified == "jwt.Parse" || qualified == "jwt.ParseWithClaims", qualified
	case "go-weak-crypto":
		switch qualified {
		case "crypto/md5.New", "crypto/md5.Sum", "crypto/sha1.New", "crypto/sha1.Sum",
			"crypto/des.NewCipher", "crypto/rc4.NewCipher":
			return true, qualified
		}
		if strings.EqualFold(simple, "newMD5") {
			return true, simple
		}
		return false, ""
	case "go-weak-random":
		return qualified == "math/rand.Int" || qualified == "math/rand.Intn" ||
			qualified == "math/rand.Int31" || qualified == "math/rand.Int63" ||
			qualified == "math/rand.Float64" || qualified == "math/rand.Float32" ||
			qualified == "math/rand.Read" || qualified == "math/rand.Shuffle" ||
			strings.HasPrefix(qualified, "math/rand.Rand."), qualified
	case "go-unsafe-usage":
		if qualified == "" {
			return false, ""
		}
		return strings.HasPrefix(qualified, "unsafe."), qualified
	case "go-hardcoded-credential":
		_ = simple
		return false, ""
	case "go-insecure-deserialization":
		return qualified == "encoding/gob.NewDecoder", qualified
	case "go-information-leak":
		return s.informationLeakCall(caller, call, qualified)
	case "go-template-injection":
		return s.templateInjectionCall(caller, call)
	}
	return false, ""
}

// qualifiedCallName 包限定调用名（`strconv.Atoi` / `math/rand.Int`）；
// 非包限定（方法调用/裸函数）返回空串。
func (s *analysisState) qualifiedCallName(caller *function, call *ast.CallExpr) (qualified, simple string) {
	selector, ok := unwrapCallFun(call).(*ast.SelectorExpr)
	if !ok {
		if ident, isIdent := unwrapCallFun(call).(*ast.Ident); isIdent {
			return "", ident.Name
		}
		return "", ""
	}
	receiver, ok := selector.X.(*ast.Ident)
	if !ok {
		return "", selector.Sel.Name
	}
	if imported, ok := caller.parsedFile.imports[receiver.Name]; ok {
		return imported + "." + selector.Sel.Name, selector.Sel.Name
	}
	receiverType := s.variableTypeName(caller, receiver.Name)
	if strings.HasSuffix(receiverType, ".Rand") {
		alias := strings.TrimSuffix(receiverType, ".Rand")
		if imported, ok := caller.parsedFile.imports[alias]; ok && imported == "math/rand" {
			return "math/rand.Rand." + selector.Sel.Name, selector.Sel.Name
		}
	}
	return "", selector.Sel.Name
}

func (s *analysisState) authMiddlewareBypassLine(function *function, current rule) (int, bool) {
	if !strings.EqualFold(strings.TrimSpace(current.code), "go-auth-middleware-bypass") {
		return 0, false
	}
	line := 0
	var linePos token.Pos
	ast.Inspect(function.decl.Body, func(node ast.Node) bool {
		if line > 0 {
			return false
		}
		block, ok := node.(*ast.BlockStmt)
		if !ok {
			return true
		}
		if currentLine, currentPos, ok := s.authMiddlewareBypassLineInBlock(block); ok {
			// 闭包体内的命中归闭包合成函数上报。
			if !s.ownedByOtherClosure(function, currentPos) {
				line, linePos = currentLine, currentPos
				return false
			}
		}
		return true
	})
	_ = linePos
	return line, line > 0
}

func (s *analysisState) authMiddlewareBypassLineInBlock(block *ast.BlockStmt) (int, token.Pos, bool) {
	sawNonTerminatingFailure := false
	for _, statement := range block.List {
		text := strings.ToLower(strings.ReplaceAll(formatNode(s.fset, statement), " ", ""))
		if sawNonTerminatingFailure && containsAuthContinuation(text) {
			return s.fset.Position(statement.Pos()).Line, statement.Pos(), true
		}
		if containsAuthFailure(text) && !stmtHasReturn(statement) {
			sawNonTerminatingFailure = true
		}
	}
	return 0, token.NoPos, false
}

func containsAuthFailure(text string) bool {
	return strings.Contains(text, "statusunauthorized") ||
		strings.Contains(text, "statusforbidden") ||
		strings.Contains(text, "writeheader(401") ||
		strings.Contains(text, "writeheader(403") ||
		strings.Contains(text, ".status(401") ||
		strings.Contains(text, ".status(403") ||
		strings.Contains(text, ".json(401") ||
		strings.Contains(text, ".json(403")
}

func containsAuthContinuation(text string) bool {
	return strings.Contains(text, ".next(") ||
		strings.Contains(text, ".servehttp(") ||
		strings.Contains(text, ".handle(") ||
		strings.Contains(text, ".handlefunc(")
}

// raceConditionLine 检测 go-race-condition：并发上下文中的包级变量 read-modify-write 无同步。
// 启发式门槛（满足并发上下文 + 无同步原语后，命中任一模式才报，控制误报）：
//  1. 丢失更新：函数对某包级变量既有赋值写、又在别处读取。
//     函数内 :=/var/参数新声明的同名局部变量（遮蔽包级变量）不计入写/读——
//     否则 `balance, ok := svc.Transfer(...)` 会把局部遮蔽误判成包级写。
//  2. 并发 map 写：对包级 map 做下标赋值（m[k]=v）。Go 的并发 map 读写会
//     直接 panic，单次并发上下文内的无锁写本身即风险，不要求同函数再读。
//  3. 处于并发上下文：HTTP handler（签名含 http.ResponseWriter / *gin.Context / *echo.Context）、
//     或函数体内有 go 语句 / time.Sleep（扩大竞争窗口的常见写法）；
//  4. 函数体内没有任何同步原语（.lock(/.rlock(/atomic./.once./.waitgroup）。
func (s *analysisState) raceConditionLine(function *function, current rule) (int, bool) {
	if !strings.EqualFold(strings.TrimSpace(current.code), "go-race-condition") {
		return 0, false
	}
	if function == nil || function.decl == nil || function.decl.Body == nil || len(s.packageVars) == 0 {
		return 0, false
	}
	if !raceConcurrencyContext(function) || raceHasSynchronization(function) {
		return 0, false
	}
	localDecls := raceLocalDeclarations(function)
	isPackageVar := func(name string) bool {
		return s.packageVars[name] && !localDecls[name]
	}
	writeLines := make(map[string]int)
	writePos := make(map[string]token.Pos)
	recordWrite := func(name string, pos token.Pos) {
		if _, seen := writeLines[name]; !seen {
			writeLines[name] = s.fset.Position(pos).Line
		}
		if _, seen := writePos[name]; !seen {
			writePos[name] = pos
		}
	}
	writeTargets := make(map[token.Pos]bool)
	mapWriteLines := make(map[string]int)
	ast.Inspect(function.decl.Body, func(node ast.Node) bool {
		switch current := node.(type) {
		case *ast.AssignStmt:
			for _, left := range current.Lhs {
				if name, ok := left.(*ast.Ident); ok && isPackageVar(name.Name) {
					recordWrite(name.Name, current.Pos())
					writeTargets[left.Pos()] = true
				}
				// 包级 map 下标赋值：m[k] = v / m[k] += v 等
				if index, ok := left.(*ast.IndexExpr); ok {
					if name, ok := index.X.(*ast.Ident); ok && isPackageVar(name.Name) {
						recordWrite(name.Name, current.Pos())
						writeTargets[index.Pos()] = true
						if _, exists := mapWriteLines[name.Name]; !exists {
							mapWriteLines[name.Name] = s.fset.Position(current.Pos()).Line
						}
					}
				}
			}
		case *ast.IncDecStmt:
			if name, ok := current.X.(*ast.Ident); ok && isPackageVar(name.Name) {
				recordWrite(name.Name, current.Pos())
				writeTargets[current.X.Pos()] = true
			}
		}
		return true
	})
	if len(writeLines) == 0 {
		return 0, false
	}
	reads := make(map[string]bool)
	ast.Inspect(function.decl.Body, func(node ast.Node) bool {
		if ident, ok := node.(*ast.Ident); ok && isPackageVar(ident.Name) && !writeTargets[ident.Pos()] {
			reads[ident.Name] = true
		}
		return true
	})
	line := 0
	for name, writeLine := range writeLines {
		if reads[name] && (line == 0 || writeLine < line) &&
			!s.ownedByOtherClosure(function, writePos[name]) {
			line = writeLine
		}
	}
	if line == 0 {
		// 无同函数 RMW 时,回退检查并发 map 写(下标赋值)
		for _, writeLine := range mapWriteLines {
			if writeLine > 0 && (line == 0 || writeLine < line) {
				line = writeLine
			}
		}
	}
	return line, line > 0
}

// raceLocalDeclarations 收集函数内新声明的局部标识符（参数、:= 左值、var 声明）。
// 用于把遮蔽包级变量的局部名从 go-race-condition 的写/读匹配中排除。
func raceLocalDeclarations(function *function) map[string]bool {
	locals := make(map[string]bool)
	if function.decl.Type != nil {
		if function.decl.Type.Params != nil {
			for _, field := range function.decl.Type.Params.List {
				for _, name := range field.Names {
					locals[name.Name] = true
				}
			}
		}
		if function.decl.Type.Results != nil {
			for _, field := range function.decl.Type.Results.List {
				for _, name := range field.Names {
					locals[name.Name] = true
				}
			}
		}
	}
	if function.decl.Body == nil {
		return locals
	}
	ast.Inspect(function.decl.Body, func(node ast.Node) bool {
		switch current := node.(type) {
		case *ast.AssignStmt:
			if current.Tok == token.DEFINE {
				for _, left := range current.Lhs {
					if name, ok := left.(*ast.Ident); ok {
						locals[name.Name] = true
					}
				}
			}
		case *ast.DeclStmt:
			if generic, ok := current.Decl.(*ast.GenDecl); ok && generic.Tok == token.VAR {
				for _, spec := range generic.Specs {
					if valueSpec, ok := spec.(*ast.ValueSpec); ok {
						for _, name := range valueSpec.Names {
							locals[name.Name] = true
						}
					}
				}
			}
		}
		return true
	})
	return locals
}

// raceConcurrencyContext 判断函数是否运行在并发上下文中。
func raceConcurrencyContext(function *function) bool {
	if function.decl.Type != nil {
		signature := formatNode(token.NewFileSet(), function.decl.Type)
		if strings.Contains(signature, "http.ResponseWriter") ||
			strings.Contains(signature, "gin.Context") ||
			strings.Contains(signature, "echo.Context") ||
			strings.Contains(signature, "fasthttp.RequestHandler") {
			return true
		}
	}
	if function.decl.Body == nil {
		return false
	}
	concurrent := false
	ast.Inspect(function.decl.Body, func(node ast.Node) bool {
		if concurrent {
			return false
		}
		switch current := node.(type) {
		case *ast.GoStmt:
			concurrent = true
			return false
		case *ast.CallExpr:
			if strings.Contains(strings.ToLower(formatNode(token.NewFileSet(), current)), "time.sleep(") {
				concurrent = true
				return false
			}
		}
		return true
	})
	return concurrent
}

// raceHasSynchronization 检测函数体内是否出现同步原语文本。
func raceHasSynchronization(function *function) bool {
	if function.decl.Body == nil {
		return false
	}
	text := strings.ToLower(strings.ReplaceAll(formatNode(token.NewFileSet(), function.decl.Body), " ", ""))
	return strings.Contains(text, ".lock(") || strings.Contains(text, ".rlock(") ||
		strings.Contains(text, "atomic.") || strings.Contains(text, ".once(") ||
		strings.Contains(text, "sync.waitgroup") || strings.Contains(text, ".waitgroup")
}

// goroutineLeakLine 检测 go-goroutine-leak：go func(){}() 中的裸 channel 接收
// 既不在 select 中、也没有 ctx.Done() 取消路径，goroutine 将永久阻塞。
func (s *analysisState) goroutineLeakLine(function *function, current rule) (int, bool) {
	if !strings.EqualFold(strings.TrimSpace(current.code), "go-goroutine-leak") {
		return 0, false
	}
	if function == nil || function.decl == nil || function.decl.Body == nil {
		return 0, false
	}
	line := 0
	ast.Inspect(function.decl.Body, func(node ast.Node) bool {
		if line > 0 {
			return false
		}
		goStmt, ok := node.(*ast.GoStmt)
		if !ok {
			return true
		}
		literal, ok := goStmt.Call.Fun.(*ast.FuncLit)
		if !ok || literal.Body == nil {
			return true
		}
		if goroutineBodyLeaks(literal.Body) && !s.ownedByOtherClosure(function, goStmt.Pos()) {
			line = s.fset.Position(goStmt.Pos()).Line
			return false
		}
		return true
	})
	return line, line > 0
}

// goroutineBodyLeaks 判断 goroutine 体是否存在不在 select 内、且无取消出口的阻塞接收。
func goroutineBodyLeaks(body *ast.BlockStmt) bool {
	bodyText := strings.ToLower(formatNode(token.NewFileSet(), body))
	if strings.Contains(bodyText, ".done()") || strings.Contains(bodyText, "context.canceled") ||
		strings.Contains(bodyText, "time.after(") {
		return false
	}
	type tokenRange struct{ start, end token.Pos }
	var selectRanges []tokenRange
	ast.Inspect(body, func(node ast.Node) bool {
		if selectStmt, ok := node.(*ast.SelectStmt); ok {
			selectRanges = append(selectRanges, tokenRange{selectStmt.Pos(), selectStmt.End()})
		}
		return true
	})
	leaked := false
	ast.Inspect(body, func(node ast.Node) bool {
		if leaked {
			return false
		}
		unary, ok := node.(*ast.UnaryExpr)
		if !ok || unary.Op != token.ARROW {
			return true
		}
		for _, current := range selectRanges {
			if unary.Pos() >= current.start && unary.End() <= current.end {
				return true
			}
		}
		leaked = true
		return false
	})
	return leaked
}

func stmtHasReturn(statement ast.Stmt) bool {
	found := false
	ast.Inspect(statement, func(node ast.Node) bool {
		if found {
			return false
		}
		if _, ok := node.(*ast.ReturnStmt); ok {
			found = true
			return false
		}
		return true
	})
	return found
}

func compositePatternRuleMatches(current rule, literal *ast.CompositeLit) bool {
	if !strings.EqualFold(strings.TrimSpace(current.code), "go-insecure-tls") {
		return false
	}
	for _, element := range literal.Elts {
		keyValue, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, keyOK := keyValue.Key.(*ast.Ident)
		value, valueOK := keyValue.Value.(*ast.Ident)
		if keyOK && valueOK && key.Name == "InsecureSkipVerify" && value.Name == "true" {
			return true
		}
	}
	return false
}

func recommendationFor(ruleCode string) string {
	switch {
	case strings.Contains(ruleCode, "sql"):
		return "Use parameterized SQL queries and do not concatenate untrusted input into query text."
	case strings.Contains(ruleCode, "command"):
		return "Avoid shell execution; use a fixed command and allowlisted argument values."
	case strings.Contains(ruleCode, "path"):
		return "Normalize the path and enforce that the resolved path stays beneath an allowlisted root."
	case strings.Contains(ruleCode, "ssrf"):
		return "Validate scheme, hostname and resolved IP address against an outbound allowlist."
	case strings.Contains(ruleCode, "xss"):
		return "Escape untrusted values with html.EscapeString before writing them into HTML responses, or render via html/template."
	case strings.Contains(ruleCode, "redirect"):
		return "Only redirect to site-relative paths that start with a single slash and reject absolute or protocol-relative URLs."
	case strings.Contains(ruleCode, "unsafe"):
		return "Remove unsafe pointer conversions; use ordinary []byte/string copies to keep the type system guarantees."
	case strings.Contains(ruleCode, "race"):
		return "Protect shared state read-modify-write sections with sync.Mutex or sync/atomic operations."
	case strings.Contains(ruleCode, "goroutine"):
		return "Give every blocking goroutine an exit path: select on ctx.Done() and always cancel the context."
	case strings.Contains(ruleCode, "csrf"):
		return "Require a per-session CSRF token and validate SameSite or Origin protections on state-changing requests."
	case strings.Contains(ruleCode, "deserialization"):
		return "Do not deserialize untrusted gob payloads; use a safe format with strict size and field allowlists."
	case strings.Contains(ruleCode, "information-leak"):
		return "Return generic client errors and keep stack traces, environment values, and database details in server-side logs."
	case strings.Contains(ruleCode, "template-injection"):
		return "Keep templates fixed and pass user input as data rather than concatenating it into template source."
	case strings.Contains(ruleCode, "idor"):
		return "Verify object ownership against the authenticated principal before returning the object or sensitive fields."
	default:
		return "Review the matched security-sensitive expression and apply the rule-specific secure API pattern."
	}
}

func logicalID(packagePath, receiver, name, signature string) string {
	receiverPrefix := ""
	if receiver != "" {
		receiverPrefix = receiver + "."
	}
	return "go:" + packagePath + "#" + receiverPrefix + name + strings.TrimSpace(signature)
}

func receiverType(receivers *ast.FieldList) string {
	if receivers == nil || len(receivers.List) == 0 {
		return ""
	}
	return formatNode(token.NewFileSet(), receivers.List[0].Type)
}

// receiverVarName receiver 变量名（`func (s *T) M()` 中的 s），供字段链
// receiver（s.repo.M()）类型解析定位基准类型。
func receiverVarName(receivers *ast.FieldList) string {
	if receivers == nil || len(receivers.List) == 0 {
		return ""
	}
	names := receivers.List[0].Names
	if len(names) == 0 {
		return ""
	}
	return names[0].Name
}

func parameterNames(fields *ast.FieldList) []string {
	if fields == nil {
		return nil
	}
	var names []string
	for _, field := range fields.List {
		if len(field.Names) == 0 {
			names = append(names, fmt.Sprintf("arg%d", len(names)))
			continue
		}
		for _, name := range field.Names {
			names = append(names, name.Name)
		}
	}
	return names
}

func formatNode(fset *token.FileSet, node any) string {
	if node == nil {
		return ""
	}
	var buffer bytes.Buffer
	if err := format.Node(&buffer, fset, node); err != nil {
		return ""
	}
	return buffer.String()
}

func warning(code, message, stage, severity string) model.AnalysisWarning {
	return model.AnalysisWarning{Code: code, Message: message, Stage: stage, Severity: severity}
}

func (s *analysisState) handleContext(ctx context.Context) error {
	err := ctx.Err()
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		s.markPartial("GO_ANALYSIS_TIMEOUT",
			"analysis timeout reached; returning partial Go analysis result",
			"ANALYZE")
		return nil
	}
	return err
}

func (s *analysisState) markPartial(code, message, stage string) {
	s.partial = true
	for _, existing := range s.warnings {
		if existing.Code == code && existing.Stage == stage {
			return
		}
	}
	s.warnings = append(s.warnings, warning(code, message, stage, "WARNING"))
}

func contextError(ctx context.Context) error {
	return ctx.Err()
}

func deduplicateFindings(findings []model.UnifiedFinding) []model.UnifiedFinding {
	byKey := make(map[string]model.UnifiedFinding)
	for _, finding := range findings {
		byKey[finding.FindingKey] = finding
	}
	return mapFindings(byKey)
}

func mapFindings(findings map[string]model.UnifiedFinding) []model.UnifiedFinding {
	result := make([]model.UnifiedFinding, 0, len(findings))
	for _, finding := range findings {
		result = append(result, finding)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].File == result[j].File {
			if result[i].Line == result[j].Line {
				return result[i].RuleCode < result[j].RuleCode
			}
			return result[i].Line < result[j].Line
		}
		return result[i].File < result[j].File
	})
	return result
}

func stringValue(value any) string {
	text, _ := value.(string)
	return text
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func parseAnalyzerOptions(request model.AnalysisRequest) analyzerOptions {
	maxFiles, maxBytes := configuredSourceLimits()
	options := analyzerOptions{
		includeTests:         false,
		includeGenerated:     false,
		emitNegativeVerdicts: true,
		maxCallDepth:         12,
		maxPaths:             20,
		maxFiles:             maxFiles,
		maxBytes:             maxBytes,
		maxFileBytes:         maxSingleFileSize,
		timeoutSeconds:       0,
	}
	rawOptions := mapValue(request.AnalyzerOptions, "options")
	options.includeTests = boolValue(rawOptions, request.AnalyzerOptions, "includeTests", options.includeTests)
	options.includeGenerated = boolValue(rawOptions, request.AnalyzerOptions, "includeGenerated", options.includeGenerated)
	// emitNegativeVerdicts：否定/INCONCLUSIVE finding 产出开关（默认开启，与后端
	// go-deep.evidence-only-verdicts 闸门配套；置 false 回退为不产否定 finding 的现状行为）。
	options.emitNegativeVerdicts = boolValue(rawOptions, request.AnalyzerOptions, "emitNegativeVerdicts", options.emitNegativeVerdicts)
	options.maxCallDepth = positiveIntValue(rawOptions, request.AnalyzerOptions, "maxCallDepth", options.maxCallDepth)
	options.maxPaths = positiveIntValue(rawOptions, request.AnalyzerOptions, "maxPathsPerFinding", options.maxPaths)
	// maxPaths 受硬上限约束（GO-015），配置不再被固定 10 截断。
	if options.maxPaths > maxPathsHardCeiling {
		options.maxPaths = maxPathsHardCeiling
	}
	options.timeoutSeconds = positiveIntValue(request.ResourceLimits, rawOptions, "timeoutSeconds",
		positiveIntValue(rawOptions, request.AnalyzerOptions, "timeoutSeconds", options.timeoutSeconds))
	options.maxFiles = positiveIntValue(request.ResourceLimits, rawOptions, "maxSourceFiles", options.maxFiles)
	options.maxBytes = int64(positiveIntValue(request.ResourceLimits, rawOptions, "maxSourceBytes", int(options.maxBytes)))
	options.maxFileBytes = int64(positiveIntValue(request.ResourceLimits, rawOptions, "maxSingleFileBytes", int(options.maxFileBytes)))
	return options
}

func mapValue(source map[string]any, key string) map[string]any {
	if source == nil {
		return nil
	}
	if value, ok := source[key].(map[string]any); ok {
		return value
	}
	if value, ok := source[key].(map[any]any); ok {
		result := make(map[string]any)
		for k, v := range value {
			result[fmt.Sprint(k)] = v
		}
		return result
	}
	return nil
}

func boolValue(primary, secondary map[string]any, key string, fallback bool) bool {
	for _, source := range []map[string]any{primary, secondary} {
		if source == nil {
			continue
		}
		value, ok := source[key]
		if !ok {
			continue
		}
		switch current := value.(type) {
		case bool:
			return current
		case string:
			parsed, err := strconv.ParseBool(strings.TrimSpace(current))
			if err == nil {
				return parsed
			}
		}
	}
	return fallback
}

func positiveIntValue(primary, secondary map[string]any, key string, fallback int) int {
	for _, source := range []map[string]any{primary, secondary} {
		if source == nil {
			continue
		}
		if value, ok := source[key]; ok {
			if parsed, ok := asPositiveInt(value); ok {
				return parsed
			}
		}
	}
	return fallback
}

func asPositiveInt(value any) (int, bool) {
	switch current := value.(type) {
	case int:
		return current, current > 0
	case int64:
		return int(current), current > 0 && current <= int64(^uint(0)>>1)
	case float64:
		return int(current), current >= 1
	case json.Number:
		parsed, err := strconv.Atoi(current.String())
		return parsed, err == nil && parsed > 0
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(current))
		return parsed, err == nil && parsed > 0
	default:
		return 0, false
	}
}

func configuredSourceLimits() (int, int64) {
	maxFiles := envPositiveInt("GO_ANALYSIS_WORKER_MAX_SOURCE_FILES", maxZipEntries)
	maxBytes := int64(envPositiveInt("GO_ANALYSIS_WORKER_MAX_SOURCE_BYTES", int(maxZipTotalBytes)))
	return maxFiles, maxBytes
}

func envPositiveInt(key string, fallback int) int {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 1 {
		return fallback
	}
	return parsed
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func minInt64(left, right int64) int64 {
	if left < right {
		return left
	}
	return right
}
