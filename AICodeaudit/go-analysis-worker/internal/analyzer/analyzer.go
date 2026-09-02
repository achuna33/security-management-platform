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
	"sort"
	"strconv"
	"strings"
	"time"

	"com.codeaudit/go-analysis-worker/internal/model"
)

const analyzerVersion = "go-deep-ast/0.1.0"

var (
	errCancelled            = errors.New("analysis cancelled")
	credentialName          = regexp.MustCompile(`(?i)(password|passwd|secret|token|api_?key|access_?key|private_?key|credential)`)
	maxZipEntries           = 20000
	maxZipTotalBytes  int64 = 256 * 1024 * 1024
	maxSingleFileSize int64 = 32 * 1024 * 1024
)

type Analyzer interface {
	Analyze(context.Context, model.AnalysisRequest) (*model.AnalysisResult, error)
}

type astAnalyzer struct{}

type analyzerOptions struct {
	includeTests     bool
	includeGenerated bool
	maxCallDepth     int
	maxPaths         int
	maxFiles         int
	maxBytes         int64
	maxFileBytes     int64
	timeoutSeconds   int
}

func New() Analyzer {
	return &astAnalyzer{}
}

type sourceFile struct {
	path string
	data []byte
}

type parsedFile struct {
	path        string
	ast         *ast.File
	imports     map[string]string
	packageName string
}

type function struct {
	id              string
	name            string
	receiver        string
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
	sanitizedRules map[string]bool
	evidence       []model.EvidenceStep
}

type analysisState struct {
	request       model.AnalysisRequest
	fset          *token.FileSet
	functions     []*function
	byID          map[string]*function
	byPackageName map[string]map[string][]*function
	calls         []*localCall
	unknownCalls  []*unknownCall
	callsByCaller map[string][]*localCall
	warnings      []model.AnalysisWarning
	rules         []rule
	modulePath    string
	modulePaths   map[string]string
	options       analyzerOptions
	partial       bool
	unresolved    int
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
	if strings.TrimSpace(request.ArtifactPath) == "" {
		return nil, errors.New("artifactPath is required")
	}
	options := parseAnalyzerOptions(request)
	if options.timeoutSeconds > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(options.timeoutSeconds)*time.Second)
		defer cancel()
	}
	files, warnings, err := loadSourceFiles(request.ArtifactPath, options)
	if err != nil {
		return nil, err
	}
	rules, ruleWarnings := rulesFromRequest(request)
	warnings = append(warnings, ruleWarnings...)
	state := &analysisState{
		request:       request,
		fset:          token.NewFileSet(),
		byID:          make(map[string]*function),
		byPackageName: make(map[string]map[string][]*function),
		callsByCaller: make(map[string][]*localCall),
		warnings:      warnings,
		rules:         rules,
		options:       options,
		modulePaths:   findModulePaths(files),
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
	state.indexFunctions(parsedFiles)
	state.indexCalls(ctx)
	if err := state.handleContext(ctx); err != nil {
		return nil, err
	}
	findings := state.taintFindings(ctx)
	if err := state.handleContext(ctx); err != nil {
		return nil, err
	}
	findings = append(findings, state.directPatternFindings(ctx)...)
	if err := state.handleContext(ctx); err != nil {
		return nil, err
	}
	findings = deduplicateFindings(findings)
	graph := map[string]any{
		"nodes": state.graphNodes(),
		"edges": state.graphEdges(),
	}
	completeness := "COMPLETE"
	if state.partial || len(state.warnings) > 0 {
		completeness = "PARTIAL"
	}
	result := &model.AnalysisResult{
		AnalysisRunID:     request.AnalysisRunID,
		State:             model.StateCompleted,
		Completeness:      completeness,
		Engine:            defaultString(request.Engine, "GO_DEEP"),
		AnalyzerVersion:   analyzerVersion,
		ModelPackVersion:  request.ModelPackVersion,
		Profile:           request.Profile,
		RequestedEngine:   defaultString(request.Engine, "GO_DEEP"),
		EffectiveEngine:   defaultString(request.Engine, "GO_DEEP"),
		Findings:          findings,
		CallGraph:         graph,
		Warnings:          state.warnings,
		LegacyRuleResults: map[string][]map[string]any{},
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
				"maxCallDepth":        state.options.maxCallDepth,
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

func ignoredDirectory(name string) bool {
	switch name {
	case ".git", ".idea", ".vscode", "vendor", "node_modules", "testdata":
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
		}
		parsed = append(parsed, &parsedFile{
			path:        file.path,
			ast:         astFile,
			imports:     imports,
			packageName: astFile.Name.Name,
		})
	}
	return parsed
}

func (s *analysisState) indexFunctions(files []*parsedFile) {
	for _, parsed := range files {
		packagePath := s.packagePath(parsed.path)
		modulePath, _ := s.moduleForFile(parsed.path)
		for _, decl := range parsed.ast.Decls {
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
			for index, name := range fn.params {
				fn.paramIndexes[name] = index
			}
			s.functions = append(s.functions, fn)
			s.byID[fn.id] = fn
			if s.byPackageName[packagePath] == nil {
				s.byPackageName[packagePath] = make(map[string][]*function)
			}
			s.byPackageName[packagePath][fn.name] =
				append(s.byPackageName[packagePath][fn.name], fn)
		}
	}
	sort.Slice(s.functions, func(i, j int) bool { return s.functions[i].id < s.functions[j].id })
}

func (s *analysisState) packagePath(filename string) string {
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
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			callee, dispatch, confidence := s.resolveCall(caller, call)
			if callee == nil {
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
			return true
		})
	}
}

func (s *analysisState) resolveCall(caller *function, call *ast.CallExpr) (*function, string, string) {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return uniqueFunction(s.byPackageName[caller.packagePath][fun.Name], ""), "direct", "HIGH"
	case *ast.SelectorExpr:
		if receiver, ok := fun.X.(*ast.Ident); ok {
			if importedPath, imported := caller.parsedFile.imports[receiver.Name]; imported {
				return uniqueFunction(s.byPackageName[importedPath][fun.Sel.Name], ""), "direct", "HIGH"
			}
			candidates := s.byPackageName[caller.packagePath][fun.Sel.Name]
			return uniqueFunction(candidates, ""), "method", "MEDIUM"
		}
	}
	return nil, "unresolved", "LOW"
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

func uniqueFunction(candidates []*function, receiver string) *function {
	var selected *function
	for _, candidate := range candidates {
		if receiver != "" && candidate.receiver != receiver {
			continue
		}
		if selected != nil {
			return nil
		}
		selected = candidate
	}
	return selected
}

func mightBeLocalCall(call *ast.CallExpr) bool {
	switch call.Fun.(type) {
	case *ast.Ident, *ast.SelectorExpr:
		return true
	default:
		return false
	}
}

func (s *analysisState) taintFindings(ctx context.Context) []model.UnifiedFinding {
	paramTaint := make(map[string]map[int]sourceOrigin)
	seenFindings := make(map[string]model.UnifiedFinding)
	changed := true
	for iteration := 0; iteration < len(s.functions)+1 && changed; iteration++ {
		changed = false
		for _, function := range s.functions {
			if err := contextError(ctx); err != nil {
				return mapFindings(seenFindings)
			}
			taints, findings, propagation := s.analyzeFunction(function, paramTaint[function.id])
			_ = taints
			for _, finding := range findings {
				seenFindings[finding.FindingKey] = finding
			}
			for calleeID, origins := range propagation {
				if paramTaint[calleeID] == nil {
					paramTaint[calleeID] = make(map[int]sourceOrigin)
				}
				for index, origin := range origins {
					if _, exists := paramTaint[calleeID][index]; !exists {
						paramTaint[calleeID][index] = origin
						changed = true
					}
				}
			}
		}
	}
	return mapFindings(seenFindings)
}

func (s *analysisState) analyzeFunction(
	function *function,
	paramOrigins map[int]sourceOrigin,
) (map[string]sourceOrigin, []model.UnifiedFinding, map[string]map[int]sourceOrigin) {
	taints := make(map[string]sourceOrigin)
	for index, origin := range paramOrigins {
		if index >= 0 && index < len(function.params) {
			taints[function.params[index]] = origin
		}
	}
	var findings []model.UnifiedFinding
	propagation := make(map[string]map[int]sourceOrigin)
	var walkStmt func(ast.Stmt)
	walkStmt = func(statement ast.Stmt) {
		switch node := statement.(type) {
		case *ast.BlockStmt:
			for _, child := range node.List {
				walkStmt(child)
			}
		case *ast.AssignStmt:
			for index, left := range node.Lhs {
				if index >= len(node.Rhs) {
					break
				}
				name, ok := left.(*ast.Ident)
				if !ok {
					continue
				}
				if origin, tainted := s.expressionOrigin(function, node.Rhs[index], taints); tainted {
					taints[name.Name] = origin
				} else {
					delete(taints, name.Name)
				}
			}
			for _, right := range node.Rhs {
				s.inspectCallEffects(function, right, taints, &findings, propagation)
			}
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
					if origin, tainted := s.expressionOrigin(function, valueSpec.Values[index], taints); tainted {
						taints[name.Name] = origin
					}
					s.inspectCallEffects(function, valueSpec.Values[index], taints, &findings, propagation)
				}
			}
		case *ast.ExprStmt:
			s.inspectCallEffects(function, node.X, taints, &findings, propagation)
		case *ast.ReturnStmt:
			for _, result := range node.Results {
				s.inspectCallEffects(function, result, taints, &findings, propagation)
			}
		case *ast.IfStmt:
			if node.Init != nil {
				walkStmt(node.Init)
			}
			s.inspectCallEffects(function, node.Cond, taints, &findings, propagation)
			walkStmt(node.Body)
			if node.Else != nil {
				walkStmt(node.Else)
			}
		case *ast.ForStmt:
			if node.Init != nil {
				walkStmt(node.Init)
			}
			if node.Cond != nil {
				s.inspectCallEffects(function, node.Cond, taints, &findings, propagation)
			}
			walkStmt(node.Body)
		case *ast.RangeStmt:
			s.inspectCallEffects(function, node.X, taints, &findings, propagation)
			walkStmt(node.Body)
		case *ast.SwitchStmt:
			if node.Init != nil {
				walkStmt(node.Init)
			}
			if node.Tag != nil {
				s.inspectCallEffects(function, node.Tag, taints, &findings, propagation)
			}
			walkStmt(node.Body)
		case *ast.TypeSwitchStmt:
			if node.Init != nil {
				walkStmt(node.Init)
			}
			walkStmt(node.Body)
		case *ast.CaseClause:
			for _, child := range node.Body {
				walkStmt(child)
			}
		}
	}
	walkStmt(function.decl.Body)
	return taints, findings, propagation
}

func (s *analysisState) inspectCallEffects(
	function *function,
	expression ast.Expr,
	taints map[string]sourceOrigin,
	findings *[]model.UnifiedFinding,
	propagation map[string]map[int]sourceOrigin,
) {
	ast.Inspect(expression, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		if local := s.findLocalCall(function, call); local != nil {
			for index, arg := range call.Args {
				if origin, tainted := s.expressionOrigin(function, arg, taints); tainted && index < len(local.callee.params) {
					if origin.depth >= s.options.maxCallDepth {
						s.markPartial("GO_MAX_CALL_DEPTH_REACHED",
							fmt.Sprintf("taint propagation stopped at maxCallDepth=%d", s.options.maxCallDepth),
							"TAINT")
						continue
					}
					if propagation[local.callee.id] == nil {
						propagation[local.callee.id] = make(map[int]sourceOrigin)
					}
					propagation[local.callee.id][index] = origin.withPropagation(local, index)
				}
			}
		}
		for _, currentRule := range s.rules {
			if !isTaintRule(currentRule) || !matchesSink(currentRule, call, s.fset) {
				continue
			}
			origin, argIndex, tainted := firstTaintedSinkArgument(s, function, currentRule, call, taints)
			if !tainted {
				continue
			}
			*findings = append(*findings, s.newTaintFinding(function, currentRule, call, argIndex, origin))
		}
		return true
	})
}

func (s *analysisState) findLocalCall(caller *function, call *ast.CallExpr) *localCall {
	for _, local := range s.callsByCaller[caller.id] {
		if local.call == call {
			return local
		}
	}
	return nil
}

func (s *analysisState) expressionOrigin(
	function *function,
	expression ast.Expr,
	taints map[string]sourceOrigin,
) (sourceOrigin, bool) {
	switch node := expression.(type) {
	case *ast.Ident:
		origin, ok := taints[node.Name]
		return origin, ok
	case *ast.CallExpr:
		if sanitizedRules := s.sanitizedRuleCodesForCall(node); len(sanitizedRules) > 0 {
			for _, arg := range node.Args {
				if origin, ok := s.expressionOrigin(function, arg, taints); ok {
					return origin.withSanitizers(sanitizedRules), true
				}
			}
			return sourceOrigin{}, false
		}
		if s.isSourceCall(node) {
			line := s.fset.Position(node.Pos()).Line
			expression := formatNode(s.fset, node)
			return sourceOrigin{
				file: function.file, line: line,
				method: function.name, logicalID: function.id,
				variable: expression, role: "SOURCE",
				evidence: []model.EvidenceStep{{
					Sequence: 1, Kind: "TAINT_SOURCE", Role: "SOURCE",
					File: function.file, Line: line, MethodName: function.name,
					MethodSignature: function.signature, LogicalID: function.id,
					Variable: expression, TaintState: "TAINTED",
					Description: "Untrusted input enters the Go data-flow path.",
				}},
			}, true
		}
		for _, arg := range node.Args {
			if origin, ok := s.expressionOrigin(function, arg, taints); ok {
				return origin, true
			}
		}
	case *ast.BinaryExpr:
		if origin, ok := s.expressionOrigin(function, node.X, taints); ok {
			return origin, true
		}
		return s.expressionOrigin(function, node.Y, taints)
	case *ast.ParenExpr:
		return s.expressionOrigin(function, node.X, taints)
	case *ast.SelectorExpr:
		return s.expressionOrigin(function, node.X, taints)
	case *ast.IndexExpr:
		return s.expressionOrigin(function, node.X, taints)
	case *ast.SliceExpr:
		return s.expressionOrigin(function, node.X, taints)
	}
	return sourceOrigin{}, false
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
		Description: "Tainted value propagates through call " + call.expression + ".",
		Attributes: map[string]any{
			"calleeLogicalId": call.callee.id,
			"dispatchType":    call.dispatch,
			"confidence":      call.confidence,
		},
	})
	return next
}

func (origin sourceOrigin) withSanitizers(ruleCodes map[string]bool) sourceOrigin {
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
	return next
}

func (origin sourceOrigin) isSanitizedFor(currentRule rule) bool {
	if len(origin.sanitizedRules) == 0 {
		return false
	}
	return origin.sanitizedRules[currentRule.code]
}

func (call *localCall) calleeParamName(index int) string {
	if call != nil && call.callee != nil && index >= 0 && index < len(call.callee.params) {
		return call.callee.params[index]
	}
	return fmt.Sprintf("arg%d", index)
}

func firstTaintedSinkArgument(
	state *analysisState,
	function *function,
	currentRule rule,
	call *ast.CallExpr,
	taints map[string]sourceOrigin,
) (sourceOrigin, int, bool) {
	indexes := sinkArgumentIndexes(currentRule, call)
	if len(indexes) == 0 {
		for index := range call.Args {
			indexes = append(indexes, index)
		}
	}
	for _, index := range indexes {
		if index < 0 || index >= len(call.Args) {
			continue
		}
		arg := call.Args[index]
		if origin, ok := state.expressionOrigin(function, arg, taints); ok {
			if origin.isSanitizedFor(currentRule) {
				continue
			}
			return origin, index, true
		}
	}
	return sourceOrigin{}, -1, false
}

func (s *analysisState) newTaintFinding(
	function *function,
	currentRule rule,
	call *ast.CallExpr,
	argIndex int,
	origin sourceOrigin,
) model.UnifiedFinding {
	line := s.fset.Position(call.Pos()).Line
	keyInput := currentRule.code + "\x00" + function.id + "\x00" + strconv.Itoa(line)
	hash := sha256.Sum256([]byte(keyInput))
	findingKey := fmt.Sprintf("go-deep-%x", hash[:12])
	proof := "PROVEN"
	confidence := 0.82
	if origin.role == "PARAMETER" {
		proof = "CANDIDATE"
		confidence = 0.72
	}
	evidence := appendEvidence(origin.evidence, model.EvidenceStep{
		Kind: "TAINT_SINK", Role: "SINK",
		File: function.file, Line: line, MethodName: function.name,
		MethodSignature: function.signature, LogicalID: function.id,
		Variable: fmt.Sprintf("argument[%d]", argIndex), TaintState: "TAINTED",
		Description: "Tainted value reaches " + formatNode(s.fset, call) + ".",
	})
	if len(evidence) == 1 {
		evidence = appendEvidence([]model.EvidenceStep{{
			Kind: "TAINT_SOURCE", Role: origin.role,
			File: origin.file, Line: origin.line, MethodName: origin.method,
			LogicalID: origin.logicalID, Variable: origin.variable,
			TaintState: "TAINTED", Description: "Untrusted input reaches the data-flow path.",
		}}, evidence[0])
	}
	return model.UnifiedFinding{
		FindingKey: findingKey, ProjectID: s.request.ProjectID, AuditTaskID: s.request.TaskID,
		Engine: "GO_DEEP", EngineVersion: analyzerVersion, AlgorithmVersion: "go-deep-ast-taint/1",
		RuleCode: currentRule.code, RuleVersion: s.request.ModelPackVersion,
		Title:          defaultString(currentRule.title, currentRule.code),
		Description:    defaultString(currentRule.description, "Untrusted input reaches a security-sensitive API."),
		Recommendation: recommendationFor(currentRule.code),
		RulePattern:    currentRule.code, Type: defaultString(currentRule.kind, "TAINT"),
		Severity: defaultString(currentRule.severity, "HIGH"), File: function.file, Line: line,
		MethodName: function.name, ProofStatus: proof, ConfidenceScore: confidence, Evidence: evidence,
	}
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

func (s *analysisState) directPatternFindings(ctx context.Context) []model.UnifiedFinding {
	var results []model.UnifiedFinding
	for _, function := range s.functions {
		if err := contextError(ctx); err != nil {
			return results
		}
		for _, currentRule := range s.rules {
			if line, ok := s.authMiddlewareBypassLine(function, currentRule); ok {
				results = append(results, s.newDirectFinding(function, currentRule, function.decl, line))
			}
		}
		ast.Inspect(function.decl.Body, func(node ast.Node) bool {
			switch current := node.(type) {
			case *ast.AssignStmt:
				for index, right := range current.Rhs {
					for _, currentRule := range s.rules {
						if directRuleMatches(currentRule, current, right, s.fset) {
							results = append(results, s.newDirectFinding(function, currentRule, right,
								s.fset.Position(current.Rhs[index].Pos()).Line))
						}
					}
				}
			case *ast.ValueSpec:
				for _, value := range current.Values {
					for _, currentRule := range s.rules {
						if directRuleMatches(currentRule, current, value, s.fset) {
							results = append(results, s.newDirectFinding(function, currentRule, value,
								s.fset.Position(value.Pos()).Line))
						}
					}
				}
			case *ast.CallExpr:
				for _, currentRule := range s.rules {
					if callPatternRuleMatches(currentRule, current, s.fset) {
						results = append(results, s.newDirectFinding(function, currentRule, current,
							s.fset.Position(current.Pos()).Line))
					}
				}
			case *ast.CompositeLit:
				for _, currentRule := range s.rules {
					if compositePatternRuleMatches(currentRule, current) {
						results = append(results, s.newDirectFinding(function, currentRule, current,
							s.fset.Position(current.Pos()).Line))
					}
				}
			}
			return true
		})
	}
	return results
}

func (s *analysisState) newDirectFinding(function *function, currentRule rule, node ast.Node, line int) model.UnifiedFinding {
	hash := sha256.Sum256([]byte(currentRule.code + "\x00" + function.id + "\x00" + strconv.Itoa(line)))
	return model.UnifiedFinding{
		FindingKey: fmt.Sprintf("go-deep-%x", hash[:12]),
		ProjectID:  s.request.ProjectID, AuditTaskID: s.request.TaskID,
		Engine: "GO_DEEP", EngineVersion: analyzerVersion, AlgorithmVersion: "go-deep-ast-pattern/1",
		RuleCode: currentRule.code, RuleVersion: s.request.ModelPackVersion,
		Title:          defaultString(currentRule.title, currentRule.code),
		Description:    defaultString(currentRule.description, "A security-sensitive Go API pattern was detected."),
		Recommendation: recommendationFor(currentRule.code), RulePattern: currentRule.code,
		Type:     defaultString(currentRule.kind, "SECURITY_PATTERN"),
		Severity: defaultString(currentRule.severity, "MEDIUM"), File: function.file, Line: line,
		MethodName: function.name, ProofStatus: "CANDIDATE", ConfidenceScore: 0.68,
		Evidence: []model.EvidenceStep{{
			Sequence: 1, Kind: "PATTERN", Role: "SINK", File: function.file, Line: line,
			MethodName: function.name, MethodSignature: function.signature, LogicalID: function.id,
			Description: "Matched expression: " + formatNode(s.fset, node),
		}},
	}
}

func (s *analysisState) graphNodes() []model.GraphNode {
	nodes := make([]model.GraphNode, 0, len(s.functions)+len(s.unknownCalls))
	for _, function := range s.functions {
		className := function.packagePath
		if function.receiver != "" {
			className += "." + function.receiver
		}
		nodes = append(nodes, model.GraphNode{
			ID: function.id, LogicalID: function.id, Name: function.name, ClassName: className,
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
		{code: "go-insecure-tls", title: "Go insecure TLS", severity: "HIGH", kind: "INSECURE_TLS_CONFIG"},
		{code: "go-hardcoded-credential", title: "Go hardcoded credential", severity: "HIGH", kind: "HARDCODED_CREDENTIALS"},
		{code: "go-weak-crypto", title: "Go weak crypto", severity: "MEDIUM", kind: "INSECURE_ENCRYPTION"},
		{code: "go-weak-random", title: "Go weak randomness", severity: "HIGH", kind: "WEAK_RANDOMNESS"},
		{code: "go-jwt-auth-bypass", title: "Go JWT auth bypass", severity: "HIGH", kind: "JWT_AUTH_BYPASS"},
		{code: "go-auth-middleware-bypass", title: "Go auth middleware bypass", severity: "HIGH", kind: "AUTH_BYPASS"},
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
		selected = append(selected, rule{
			code: code, title: stringValue(entry["name"]), description: stringValue(entry["description"]),
			severity: stringValue(entry["severity"]), kind: kind,
			sourcePatterns: sourcePatterns, sinkPatterns: sinkPatterns,
			sanitizerPatterns:           sanitizerPatterns,
			sinkArgumentIndexes:         intListValue(options["sinkArgumentIndices"]),
			sourcePatternsConfigured:    sourceConfigured,
			sinkPatternsConfigured:      sinkConfigured,
			sanitizerPatternsConfigured: sanitizerConfigured,
		})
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
	code := strings.ToLower(current.code)
	return current.sinkPatternsConfigured || len(current.sinkPatterns) > 0 ||
		strings.Contains(code, "sql") || strings.Contains(code, "command") ||
		strings.Contains(code, "path") || strings.Contains(code, "ssrf")
}

func matchesSink(current rule, call *ast.CallExpr, fset *token.FileSet) bool {
	text := formatNode(fset, call)
	if current.sinkPatternsConfigured {
		return matchesAnyPattern(text, current.sinkPatterns)
	}
	text = strings.ToLower(strings.ReplaceAll(text, " ", ""))
	code := strings.ToLower(current.code)
	switch {
	case strings.Contains(code, "sql"):
		name, selector := callName(call)
		if !selector {
			return false
		}
		return name == "query" || name == "querycontext" ||
			name == "queryrow" || name == "queryrowcontext" ||
			name == "exec" || name == "execcontext"
	case strings.Contains(code, "command"):
		return strings.Contains(text, "exec.command(") || strings.Contains(text, "exec.commandcontext(")
	case strings.Contains(code, "path"):
		return strings.Contains(text, "os.readfile(") || strings.Contains(text, "os.open(") ||
			strings.Contains(text, "os.writefile(") || strings.Contains(text, "os.create(") ||
			strings.Contains(text, "os.openfile(") || strings.Contains(text, "os.stat(") ||
			strings.Contains(text, "os.lstat(") || strings.Contains(text, "http.servefile(")
	case strings.Contains(code, "ssrf"):
		return strings.Contains(text, "http.get(") || strings.Contains(text, "http.post(") ||
			strings.Contains(text, "http.postform(") || strings.Contains(text, "http.newrequest(") ||
			strings.Contains(text, "http.newrequestwithcontext(") || strings.HasSuffix(text, ".do()") ||
			strings.Contains(text, ".do(")
	default:
		return false
	}
}

func callName(call *ast.CallExpr) (string, bool) {
	if call == nil {
		return "", false
	}
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return strings.ToLower(fun.Name), false
	case *ast.SelectorExpr:
		return strings.ToLower(fun.Sel.Name), true
	default:
		return "", false
	}
}

func sinkArgumentIndexes(current rule, call *ast.CallExpr) []int {
	if len(current.sinkArgumentIndexes) > 0 {
		return append([]int(nil), current.sinkArgumentIndexes...)
	}
	if call == nil || !isSQLRule(current) {
		return nil
	}
	name, selector := callName(call)
	if !selector {
		return nil
	}
	switch name {
	case "querycontext", "queryrowcontext", "execcontext":
		return []int{1}
	case "query", "queryrow", "exec":
		return []int{0}
	default:
		return nil
	}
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

func isSQLRule(current rule) bool {
	return ruleContains(current, "sql")
}

func ruleContains(current rule, needle string) bool {
	needle = strings.ToLower(needle)
	return strings.Contains(strings.ToLower(current.code), needle) ||
		strings.Contains(strings.ToLower(current.kind), needle)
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

func (s *analysisState) isSourceCall(call *ast.CallExpr) bool {
	text := formatNode(s.fset, call)
	for _, currentRule := range s.rules {
		if currentRule.sourcePatternsConfigured &&
			matchesAnyPattern(text, currentRule.sourcePatterns) {
			return true
		}
	}
	compact := strings.ToLower(strings.ReplaceAll(text, " ", ""))
	sources := []string{
		".url.query().get(", ".formvalue(", ".postformvalue(", ".pathvalue(",
		".header.get(", ".cookie(", ".query(", ".defaultquery(", ".param(",
		".postform(", ".getheader(", "os.getenv(",
	}
	for _, source := range sources {
		if strings.Contains(compact, source) {
			return true
		}
	}
	return false
}

func (s *analysisState) sanitizedRuleCodesForCall(call *ast.CallExpr) map[string]bool {
	text := formatNode(s.fset, call)
	matches := make(map[string]bool)
	for _, currentRule := range s.rules {
		if currentRule.sanitizerPatternsConfigured &&
			matchesAnyPattern(text, currentRule.sanitizerPatterns) {
			matches[currentRule.code] = true
		}
	}
	return matches
}

func directRuleMatches(current rule, node ast.Node, expression ast.Expr, fset *token.FileSet) bool {
	code := strings.ToLower(current.code)
	if strings.Contains(code, "insecure-tls") {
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
	if strings.Contains(code, "hardcoded") {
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

func callPatternRuleMatches(current rule, call *ast.CallExpr, fset *token.FileSet) bool {
	text := strings.ToLower(formatNode(fset, call))
	code := strings.ToLower(current.code)
	if strings.Contains(code, "jwt-auth") || (ruleContains(current, "jwt") && ruleContains(current, "auth")) {
		return strings.Contains(text, "signingmethodnone") ||
			strings.Contains(text, "jwt.parse(") ||
			strings.Contains(text, "jwt.parsewithclaims(")
	}
	if strings.Contains(code, "weak-crypto") {
		return strings.Contains(text, "md5.") || strings.Contains(text, "sha1.") ||
			strings.Contains(text, "des.new") || strings.Contains(text, "rc4.new")
	}
	if strings.Contains(code, "weak-random") {
		return strings.Contains(text, "rand.")
	}
	return false
}

func (s *analysisState) authMiddlewareBypassLine(function *function, current rule) (int, bool) {
	code := strings.ToLower(current.code + " " + current.kind)
	if !strings.Contains(code, "auth") || strings.Contains(code, "jwt") {
		return 0, false
	}
	line := 0
	ast.Inspect(function.decl.Body, func(node ast.Node) bool {
		if line > 0 {
			return false
		}
		block, ok := node.(*ast.BlockStmt)
		if !ok {
			return true
		}
		if currentLine, ok := s.authMiddlewareBypassLineInBlock(block); ok {
			line = currentLine
			return false
		}
		return true
	})
	return line, line > 0
}

func (s *analysisState) authMiddlewareBypassLineInBlock(block *ast.BlockStmt) (int, bool) {
	sawNonTerminatingFailure := false
	for _, statement := range block.List {
		text := strings.ToLower(strings.ReplaceAll(formatNode(s.fset, statement), " ", ""))
		if sawNonTerminatingFailure && containsAuthContinuation(text) {
			return s.fset.Position(statement.Pos()).Line, true
		}
		if containsAuthFailure(text) && !stmtHasReturn(statement) {
			sawNonTerminatingFailure = true
		}
	}
	return 0, false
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
	if !strings.Contains(strings.ToLower(current.code), "insecure-tls") {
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
		includeTests:     false,
		includeGenerated: false,
		maxCallDepth:     12,
		maxPaths:         20,
		maxFiles:         maxFiles,
		maxBytes:         maxBytes,
		maxFileBytes:     maxSingleFileSize,
		timeoutSeconds:   0,
	}
	rawOptions := mapValue(request.AnalyzerOptions, "options")
	options.includeTests = boolValue(rawOptions, request.AnalyzerOptions, "includeTests", options.includeTests)
	options.includeGenerated = boolValue(rawOptions, request.AnalyzerOptions, "includeGenerated", options.includeGenerated)
	options.maxCallDepth = positiveIntValue(rawOptions, request.AnalyzerOptions, "maxCallDepth", options.maxCallDepth)
	options.maxPaths = positiveIntValue(rawOptions, request.AnalyzerOptions, "maxPathsPerFinding", options.maxPaths)
	options.timeoutSeconds = positiveIntValue(rawOptions, request.ResourceLimits, "timeoutSeconds",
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
