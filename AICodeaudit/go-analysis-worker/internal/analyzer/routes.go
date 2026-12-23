package analyzer

import (
	"context"
	"go/ast"
	"go/token"
	"sort"
	"strconv"
	"strings"
)

// 路由注册识别（8a）：从函数体内的 handler 注册调用提取 routes facts，
// 形态对齐 Node/Python worker 的 routes 项 {method, path, handlerLogicalId}，
// 附加 framework/file/line 便于 Java 侧溯源；落在结果 callGraph 的 "routes" 键
//（worker-v2 schema 对 callGraph 是 additionalProperties: true，新增键兼容）。
//
// 覆盖框架：net/http（HandleFunc/Handle、*http.ServeMux）、gin（GET/POST/.../Any/Handle、
// Group 前缀尽力而为）、echo（GET 族/Add）、chi（Get 族/Handle/HandleFunc）、
// fiber（Get 族）。handler 实参：函数名 / 限定名 / obj.Method / (*T).Method /
// T.Method 方法表达式 / http.HandlerFunc(h) 包装 / 闭包字面量。
//
// 被注册的 handler 记入 entryFunctions：classifySource 的 Web 上下文兜底据此把
// 注册入口视为 Web 面（签名缺 http.Request 形参的框架入口不再降 UNKNOWN）。

// routeFact 输出形态（JSON 键与 Node/Python worker 对齐）。
type routeFact struct {
	Method           string
	Path             string
	HandlerLogicalID string
	Framework        string
	File             string
	Line             int
}

// extractRouteFacts 遍历全部函数体提取路由注册；调用边守卫与污点分析一致
//（闭包体内的注册归闭包所有，宿主遍历跳过避免重复归属）。
func (s *analysisState) extractRouteFacts(ctx context.Context) []routeFact {
	var facts []routeFact
	seen := make(map[string]bool)
	for _, fn := range s.functions {
		if fn.decl == nil || fn.decl.Body == nil {
			continue
		}
		if err := contextError(ctx); err != nil {
			break
		}
		scanner := &routeScanner{state: s, owner: fn}
		scanner.scan(fn.decl.Body)
		for _, fact := range scanner.facts {
			key := fact.File + "\x00" + strconv.Itoa(fact.Line) + "\x00" + fact.Path + "\x00" + fact.Method
			if seen[key] {
				continue
			}
			seen[key] = true
			facts = append(facts, fact)
			if fact.HandlerLogicalID != "" {
				s.entryFunctions[fact.HandlerLogicalID] = true
			}
		}
	}
	sort.Slice(facts, func(i, j int) bool {
		if facts[i].File != facts[j].File {
			return facts[i].File < facts[j].File
		}
		if facts[i].Line != facts[j].Line {
			return facts[i].Line < facts[j].Line
		}
		return facts[i].Path < facts[j].Path
	})
	return facts
}

// routeScanner 单函数路由扫描器：先流不敏感收集路由变量的引擎/前缀
//（gin.Default()、r.Group("/api")），再逐注册调用产出 facts。
type routeScanner struct {
	state  *analysisState
	owner  *function
	facts  []routeFact
	engine map[string]string // 路由变量 → 框架名
	prefix map[string]string // 路由变量 → Group 前缀
}

// routeMethods 直接映射方法名的注册方法（gin/echo 大写族 + chi/fiber 首字母大写族）。
var routeMethods = map[string]string{
	"GET": "GET", "POST": "POST", "PUT": "PUT", "DELETE": "DELETE",
	"PATCH": "PATCH", "HEAD": "HEAD", "OPTIONS": "OPTIONS",
	"Get": "GET", "Post": "POST", "Put": "PUT", "Delete": "DELETE",
	"Patch": "PATCH", "Head": "HEAD", "Options": "OPTIONS",
	"Any": "ANY", "any": "ANY",
}

// routeConstructorFrameworks 路由引擎构造调用方法名 → 框架名缺省
//（同名 New 按 receiver 导入路径甄别 echo/fiber/gin）。
var routeConstructorFrameworks = map[string]string{
	"Default": "gin", "NewRouter": "chi", "NewServeMux": "net_http",
}

// scan 函数体两遍扫描：第一遍收集路由变量上下文，第二遍提取注册调用。
func (sc *routeScanner) scan(body *ast.BlockStmt) {
	sc.engine = make(map[string]string)
	sc.prefix = make(map[string]string)
	ast.Inspect(body, func(node ast.Node) bool {
		if node == nil || sc.state.ownedByOtherClosure(sc.owner, node.Pos()) {
			return false
		}
		sc.collectRouteVar(node)
		return true
	})
	ast.Inspect(body, func(node ast.Node) bool {
		if node == nil || sc.state.ownedByOtherClosure(sc.owner, node.Pos()) {
			return false
		}
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		sc.collectRouteCall(call)
		return true
	})
}

// collectRouteVar 识别路由变量赋值：x := gin.Default() / x := r.Group("/api")。
func (sc *routeScanner) collectRouteVar(node ast.Node) {
	assign, ok := node.(*ast.AssignStmt)
	if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return
	}
	name, ok := assign.Lhs[0].(*ast.Ident)
	if !ok {
		return
	}
	call, ok := assign.Rhs[0].(*ast.CallExpr)
	if !ok {
		return
	}
	selector, ok := unwrapCallFun(call).(*ast.SelectorExpr)
	if !ok {
		return
	}
	receiver, _ := selector.X.(*ast.Ident)
	// Group 前缀承接：引擎沿用宿主路由变量（gin/echo/chi/fiber 的 Group 方法）。
	if receiver != nil && selector.Sel.Name == "Group" && len(call.Args) == 1 {
		if engine, ok := sc.engine[receiver.Name]; ok {
			sc.engine[name.Name] = engine
			sc.prefix[name.Name] = joinRoutePath(sc.prefix[receiver.Name], routeLiteralPath(call.Args[0]))
			return
		}
	}
	// 构造器：gin.Default/gin.New、echo.New、chi.NewRouter、http.NewServeMux、fiber.New。
	framework := routeConstructorFrameworks[selector.Sel.Name]
	if selector.Sel.Name == "New" || framework == "gin" {
		if receiver == nil {
			return
		}
		imported, ok := sc.owner.parsedFile.imports[receiver.Name]
		if !ok {
			return
		}
		switch {
		case strings.HasPrefix(imported, "github.com/gin-gonic"):
			framework = "gin"
		case strings.HasPrefix(imported, "github.com/labstack/echo"):
			framework = "echo"
		case strings.HasPrefix(imported, "github.com/gofiber/fiber"):
			framework = "fiber"
		default:
			return
		}
	}
	if framework != "" {
		sc.engine[name.Name] = framework
	}
}

// collectRouteCall 识别一次路由注册调用并产出 fact。
func (sc *routeScanner) collectRouteCall(call *ast.CallExpr) {
	if len(call.Args) < 2 {
		return
	}
	selector, ok := unwrapCallFun(call).(*ast.SelectorExpr)
	if !ok {
		return
	}
	receiver, ok := selector.X.(*ast.Ident)
	if !ok {
		return
	}
	methodName := selector.Sel.Name
	framework := ""
	method := ""
	var handlerArg ast.Expr

	switch {
	case sc.owner.parsedFile.imports[receiver.Name] == "net/http":
		// 标准库 http.HandleFunc(path, h) / http.Handle(path, h)。
		if methodName != "HandleFunc" && methodName != "Handle" {
			return
		}
		if method = "ANY"; routeLiteralPath(call.Args[0]) == "" {
			return
		}
		framework, handlerArg = "net_http", call.Args[1]
		sc.emit(call, receiver.Name, framework, method, routeLiteralPath(call.Args[0]), handlerArg)
		return
	case sc.engine[receiver.Name] == "net_http" || sc.engine[receiver.Name] == "chi":
		// ServeMux / chi 的 HandleFunc(path, h) 与 Handle(path, h)。
		if methodName != "HandleFunc" && methodName != "Handle" {
			return
		}
		if routeLiteralPath(call.Args[0]) == "" {
			return
		}
		framework, method, handlerArg = sc.engine[receiver.Name], "ANY", call.Args[1]
		sc.emit(call, receiver.Name, framework, method, routeLiteralPath(call.Args[0]), handlerArg)
		return
	case methodName == "Handle" || methodName == "Add":
		// gin/echo 的 Handle/Add(method, path, h)：arg0 是方法名字面量。
		if len(call.Args) < 3 {
			return
		}
		method = routeLiteralPath(call.Args[0])
		if method == "" {
			return
		}
		method = strings.ToUpper(method)
		path := routeLiteralPath(call.Args[1])
		framework, handlerArg = sc.engine[receiver.Name], call.Args[2]
		sc.emit(call, receiver.Name, framework, method, path, handlerArg)
		return
	default:
		normalized, ok := routeMethods[methodName]
		if !ok {
			return
		}
		path := routeLiteralPath(call.Args[0])
		if path == "" || !strings.HasPrefix(path, "/") {
			return
		}
		sc.emit(call, receiver.Name, sc.engine[receiver.Name], normalized, path, call.Args[1])
	}
}

// emit 解析 handler 并落一条 fact（handler 不可解析不入 inventory，避免占位）。
// 路径合并 receiver 变量的 Group 前缀（尽力而为）。
func (sc *routeScanner) emit(call *ast.CallExpr, receiverName, framework, method, path string, handlerArg ast.Expr) {
	handlerID := sc.resolveHandler(handlerArg)
	if handlerID == "" {
		return
	}
	path = joinRoutePath(sc.prefix[receiverName], path)
	sc.facts = append(sc.facts, routeFact{
		Method:           method,
		Path:             path,
		HandlerLogicalID: handlerID,
		Framework:        framework,
		File:             sc.owner.file,
		Line:             sc.state.fset.Position(call.Pos()).Line,
	})
}

// routeLiteralPath 字符串字面量实参 → 路径文本（非字面量返回空串）。
func routeLiteralPath(arg ast.Expr) string {
	if arg == nil {
		return ""
	}
	literal, ok := arg.(*ast.BasicLit)
	if !ok || literal.Kind != token.STRING {
		return ""
	}
	unquoted, err := strconv.Unquote(literal.Value)
	if err != nil {
		return ""
	}
	return unquoted
}

// joinRoutePath 合并 Group 前缀与注册路径（避免双斜杠）。
func joinRoutePath(prefix, path string) string {
	if prefix == "" {
		return path
	}
	if strings.HasSuffix(prefix, "/") && strings.HasPrefix(path, "/") {
		return prefix + strings.TrimPrefix(path, "/")
	}
	return prefix + path
}

// resolveHandler handler 实参 → 函数 logicalID（不可解析返回空串）。
func (sc *routeScanner) resolveHandler(expr ast.Expr) string {
	switch node := expr.(type) {
	case *ast.ParenExpr:
		return sc.resolveHandler(node.X)
	case *ast.FuncLit:
		if closure := sc.state.closuresByNode[node]; closure != nil {
			return closure.id
		}
	case *ast.CallExpr:
		// http.HandlerFunc(h) / gin.WrapF 等包装：递归解析首个实参。
		if selector, ok := unwrapCallFun(node).(*ast.SelectorExpr); ok &&
			(selector.Sel.Name == "HandlerFunc" || selector.Sel.Name == "Handler") &&
			len(node.Args) > 0 {
			return sc.resolveHandler(node.Args[0])
		}
	case *ast.Ident:
		if node.Name == "_" || node.Name == "nil" {
			return ""
		}
		// 局部函数值变量（fn := func(){...} / fn := pkg.Foo）。
		if targets := sc.state.functionBindings[sc.owner.id][node.Name]; len(targets) > 0 {
			return targets[0].id
		}
		// 包级函数名。
		if unique := uniqueFunctions(sc.state.byPackageName[sc.owner.packagePath][node.Name]); unique != nil {
			return unique[0].id
		}
	case *ast.SelectorExpr:
		return sc.resolveSelectorHandler(node)
	}
	return ""
}

// resolveSelectorHandler 限定名/方法值/方法表达式 handler 解析。
func (sc *routeScanner) resolveSelectorHandler(node *ast.SelectorExpr) string {
	// (*T).Method 方法表达式：先剥 ParenExpr(StarExpr(T))。
	if paren, ok := node.X.(*ast.ParenExpr); ok {
		if star, ok := paren.X.(*ast.StarExpr); ok {
			if ident, ok := star.X.(*ast.Ident); ok {
				return sc.methodExprHandler(ident.Name, node.Sel.Name)
			}
		}
		return sc.methodTypeHandlerChain(node)
	}
	receiver, ok := node.X.(*ast.Ident)
	if !ok {
		// 链式 receiver（a.b.Method）：字段链类型分派。
		if chainType := sc.state.selectorChainType(sc.owner, node.X); chainType != "" {
			return sc.methodTypeHandler(chainType, node.Sel.Name)
		}
		return ""
	}
	// 限定名 pkg.h：按导入路径解析。
	if imported, ok := sc.owner.parsedFile.imports[receiver.Name]; ok {
		if unique := uniqueFunctions(sc.state.byPackageName[imported][node.Sel.Name]); unique != nil {
			return unique[0].id
		}
		return ""
	}
	// 方法表达式 T.Method（T 为项目内类型）。
	if sc.state.isProjectType(sc.owner, receiver.Name) {
		return sc.methodExprHandler(receiver.Name, node.Sel.Name)
	}
	// obj.Method：按 receiver 静态类型分派。
	if typeName := sc.state.variableTypeName(sc.owner, receiver.Name); typeName != "" {
		return sc.methodTypeHandler(typeName, node.Sel.Name)
	}
	return ""
}

// methodTypeHandlerChain 链式/括号包裹 receiver 的兜底（类型不可证返回空串）。
func (sc *routeScanner) methodTypeHandlerChain(node *ast.SelectorExpr) string {
	if chainType := sc.state.selectorChainType(sc.owner, node.X); chainType != "" {
		return sc.methodTypeHandler(chainType, node.Sel.Name)
	}
	return ""
}

// methodExprHandler 类型方法表达式 T.Method → 接收者匹配的方法 logicalID。
func (sc *routeScanner) methodExprHandler(typeName, methodName string) string {
	candidates := dedupeFunctions(sc.state.methodsByName[methodName])
	base := receiverBaseName(typeName)
	for _, candidate := range candidates {
		if receiverBaseName(candidate.receiver) == base {
			return candidate.id
		}
	}
	if promoted := sc.state.promotedMethodCandidates(sc.owner, base, methodName); len(promoted) > 0 {
		return promoted[0].id
	}
	return ""
}

// methodTypeHandler 已知 receiver 静态类型时的 handler 方法解析。
func (sc *routeScanner) methodTypeHandler(typeName, methodName string) string {
	candidates, _, _ := sc.state.resolveMethodByType(sc.owner, typeName, methodName)
	if len(candidates) > 0 {
		return candidates[0].id
	}
	return ""
}
