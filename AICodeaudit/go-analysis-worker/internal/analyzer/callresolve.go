package analyzer

import (
	"go/ast"
	"go/token"
	"sort"
	"strings"
)

// 调用解析 v2（GO-002）：在 AST 级引入"类型感知的保守解析"，
// 目标不是完整 go/types，而是让以下形态不再退化为 unresolved：
//   - 接口方法调用 `h.Handle(v)`：参数静态类型为项目内接口 → 建立
//     "接口方法 → 全部同名候选实现"的保守候选边（dispatch=interface, LOW）；
//   - 指针/值接收者归一：`(*S).M` 与 `S.M` 视作同一方法集；
//   - 具体类型方法调用：参数静态类型为项目内类型 → 精确解析到接收者方法；
//   - 函数值/闭包：`fn := func(){...}` / `fn := pkg.Foo` / `fn := x.Method`，
//     `fn(...)` 解析到绑定目标；闭包体作为合成函数参与索引与污点分析；
//   - 泛型实例化调用 `pkg.Foo[T](x)`：剥掉类型实参还原被调函数。
//
// 仍无法解析的调用保留 UNRESOLVED_CALL 记账（不断言安全）。

// typeDeclKind 项目内类型声明索引：类型简单名 → 是否接口。
type typeIndex struct {
	byPackage map[string]map[string]bool // packagePath -> typeName -> isInterface
	// structFields 结构体字段类型表：packagePath -> typeName -> fieldName -> 字段类型名，
	// 支撑 `s.repo.FindByID(...)` 这类"字段访问链 receiver"的静态类型解析。
	structFields map[string]map[string]map[string]string
}

func (s *analysisState) indexTypeDecls(files []*parsedFile) {
	s.typeDecls = &typeIndex{
		byPackage:    make(map[string]map[string]bool),
		structFields: make(map[string]map[string]map[string]string),
	}
	for _, parsed := range files {
		packagePath := s.packagePath(parsed.path)
		if s.typeDecls.byPackage[packagePath] == nil {
			s.typeDecls.byPackage[packagePath] = make(map[string]bool)
		}
		for _, decl := range parsed.ast.Decls {
			generic, ok := decl.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range generic.Specs {
				typeSpec, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				_, isInterface := typeSpec.Type.(*ast.InterfaceType)
				s.typeDecls.byPackage[packagePath][typeSpec.Name.Name] = isInterface
				if structType, isStruct := typeSpec.Type.(*ast.StructType); isStruct {
					s.indexStructFields(packagePath, typeSpec.Name.Name, structType)
				}
			}
		}
	}
}

// indexStructFields 登记结构体字段名 → 静态类型名（跨包字段按限定名保留，
// 解析时经字段声明所在文件的 imports 归一为导入路径限定名）。
func (s *analysisState) indexStructFields(packagePath, typeName string, structType *ast.StructType) {
	if structType == nil || structType.Fields == nil {
		return
	}
	if s.typeDecls.structFields[packagePath] == nil {
		s.typeDecls.structFields[packagePath] = make(map[string]map[string]string)
	}
	fields := s.typeDecls.structFields[packagePath][typeName]
	if fields == nil {
		fields = make(map[string]string)
		s.typeDecls.structFields[packagePath][typeName] = fields
	}
	for _, field := range structType.Fields.List {
		if field.Type == nil {
			continue
		}
		typeName := formatNode(token.NewFileSet(), field.Type)
		for _, name := range field.Names {
			fields[name.Name] = typeName
		}
	}
}

// structFieldType 查询结构体字段的静态类型名（typeName 去指针后的简单名/限定名均可）。
func (s *analysisState) structFieldType(caller *function, typeName, fieldName string) string {
	if s.typeDecls == nil {
		return ""
	}
	base := strings.TrimPrefix(typeName, "*")
	packagePath := caller.packagePath
	if index := strings.LastIndex(base, "."); index >= 0 {
		packageAlias, name := base[:index], base[index+1:]
		if imported, ok := caller.parsedFile.imports[packageAlias]; ok {
			packagePath = imported
			base = name
		}
	}
	decls := s.typeDecls.structFields[packagePath]
	if decls == nil {
		return ""
	}
	fields := decls[base]
	if fields == nil {
		return ""
	}
	return fields[fieldName]
}

// isProjectInterface 类型名（已去指针）在项目内声明为接口。
func (s *analysisState) isProjectInterface(caller *function, typeName string) bool {
	if s.typeDecls == nil {
		return false
	}
	// 限定名（pkg.Iface）优先按导入解析，简单名按当前包。
	if index := strings.LastIndex(typeName, "."); index >= 0 {
		packageAlias, name := typeName[:index], typeName[index+1:]
		if imported, ok := caller.parsedFile.imports[packageAlias]; ok {
			if decls := s.typeDecls.byPackage[imported]; decls != nil {
				return decls[name]
			}
		}
		return false
	}
	decls := s.typeDecls.byPackage[caller.packagePath]
	return decls != nil && decls[typeName]
}

// isProjectType 类型名在项目任意包声明过（接口或具体类型）。
func (s *analysisState) isProjectType(caller *function, typeName string) bool {
	if s.typeDecls == nil {
		return false
	}
	if index := strings.LastIndex(typeName, "."); index >= 0 {
		packageAlias, name := typeName[:index], typeName[index+1:]
		if imported, ok := caller.parsedFile.imports[packageAlias]; ok {
			if decls := s.typeDecls.byPackage[imported]; decls != nil {
				_, exists := decls[name]
				return exists
			}
		}
		return false
	}
	for _, decls := range s.typeDecls.byPackage {
		if _, exists := decls[typeName]; exists {
			return true
		}
	}
	return false
}

// receiverOfCallExpr 取 `x.M(...)` 中 x 的静态类型名（去指针、去包路径前缀按导入解析），
// 可得时返回基础类型限定名；不可得返回空串。
func (s *analysisState) receiverTypeName(caller *function, call *ast.CallExpr) string {
	selector, ok := unwrapCallFun(call).(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	receiver, ok := selector.X.(*ast.Ident)
	if !ok {
		return ""
	}
	return s.variableTypeName(caller, receiver.Name)
}

// variableTypeName 变量（参数/局部变量）的静态类型名；含 `var x T`、
// `x := T{}` / `x := &T{}` 推导。跨包限定名（如 sql.DB）按原样返回。
func (s *analysisState) variableTypeName(caller *function, name string) string {
	if caller == nil {
		return ""
	}
	if typeName, ok := caller.paramTypes[name]; ok && typeName != "" {
		return typeName
	}
	if typeName, ok := caller.localVarTypes[name]; ok && typeName != "" {
		return typeName
	}
	return ""
}

// collectLocalVarTypes 预扫函数体：变量名 → 静态类型名（流不敏感，够用即可）。
// 覆盖 `var x T`、`x := T{}`、`x := &T{}`、`x := make(T, ...)`、`x := new(T)`。
func collectLocalVarTypes(fset *token.FileSet, fn *function) map[string]string {
	types := make(map[string]string)
	if fn == nil || fn.decl == nil || fn.decl.Body == nil {
		return types
	}
	record := func(name string, typeName string) {
		if name != "" && typeName != "" {
			types[name] = typeName
		}
	}
	ast.Inspect(fn.decl.Body, func(node ast.Node) bool {
		switch current := node.(type) {
		case *ast.AssignStmt:
			if len(current.Lhs) != len(current.Rhs) {
				return true
			}
			for index, left := range current.Lhs {
				ident, ok := left.(*ast.Ident)
				if !ok {
					continue
				}
				record(ident.Name, inferredTypeOfValue(fn, current.Rhs[index]))
			}
		case *ast.DeclStmt:
			declaration, ok := node.(*ast.DeclStmt).Decl.(*ast.GenDecl)
			if !ok || declaration.Tok != token.VAR {
				return true
			}
			for _, spec := range declaration.Specs {
				valueSpec, ok := spec.(*ast.ValueSpec)
				if !ok || valueSpec.Type == nil {
					continue
				}
				typeName := formatNode(fset, valueSpec.Type)
				for _, name := range valueSpec.Names {
					record(name.Name, typeName)
				}
			}
		}
		return true
	})
	return types
}

// inferredTypeOfValue 从构造表达式推断类型名（T{} / &T{} / make(T) / new(T)）。
// pkg.New 仅在导入为 math/rand 时视为 *rand.Rand；其它 New 构造器不伪造类型。
func inferredTypeOfValue(fn *function, expr ast.Expr) string {
	switch node := expr.(type) {
	case *ast.CompositeLit:
		if node.Type != nil {
			return typeBaseName(node.Type)
		}
	case *ast.UnaryExpr:
		if node.Op == token.AND {
			return inferredTypeOfValue(fn, node.X)
		}
	case *ast.CallExpr:
		if ident, ok := node.Fun.(*ast.Ident); ok {
			switch ident.Name {
			case "make", "new":
				if len(node.Args) > 0 {
					return typeBaseName(node.Args[0])
				}
			}
		}
		if selector, ok := node.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "New" {
			if receiver, ok := selector.X.(*ast.Ident); ok && fn != nil && fn.parsedFile != nil {
				if imported, ok := fn.parsedFile.imports[receiver.Name]; ok && imported == "math/rand" {
					return receiver.Name + ".Rand"
				}
			}
		}
	}
	return ""
}

func typeBaseName(expr ast.Expr) string {
	switch node := expr.(type) {
	case *ast.Ident:
		return node.Name
	case *ast.SelectorExpr:
		return formatNode(token.NewFileSet(), node)
	case *ast.StarExpr:
		return typeBaseName(node.X)
	case *ast.ArrayType, *ast.MapType:
		return ""
	}
	return ""
}

// indexClosures 把函数体中出现的函数字面量索引为合成函数（参与调用图与
// 污点分析）；ast.Inspect 会递归进入嵌套闭包，一次遍历即覆盖全部层级。
func (s *analysisState) indexClosures(files []*parsedFile) {
	parsedByPath := make(map[*parsedFile]bool, len(files))
	for _, parsed := range files {
		parsedByPath[parsed] = true
	}
	count := len(s.functions)
	for index := 0; index < len(s.functions); index++ {
		fn := s.functions[index]
		if fn.decl == nil || fn.decl.Body == nil || !parsedByPath[fn.parsedFile] {
			continue
		}
		ast.Inspect(fn.decl.Body, func(node ast.Node) bool {
			literal, ok := node.(*ast.FuncLit)
			if !ok || literal.Body == nil {
				return true
			}
			s.registerClosure(fn, literal, fn.packagePath, fn.modulePath)
			return true
		})
	}
	_ = count
	sort.Slice(s.functions, func(i, j int) bool { return s.functions[i].id < s.functions[j].id })
}

// registerClosure 为 FuncLit 建立合成函数节点（绑定到变量的情形由
// indexFunctionBindings 统一登记，这里只建节点）。
func (s *analysisState) registerClosure(host *function, literal *ast.FuncLit, packagePath, modulePath string) *function {
	if s.closuresByNode[literal] != nil {
		return s.closuresByNode[literal]
	}
	line := s.fset.Position(literal.Pos()).Line
	name := host.name + "$closure"
	signature := formatNode(s.fset, literal.Type)
	id := "go:" + packagePath + "#" + name + strings.TrimSpace(signature) + "@L" + itoa(line)
	closure := &function{
		id:              id,
		name:            name,
		signature:       "func " + strings.TrimSpace(signature),
		file:            host.file,
		startLine:       line,
		endLine:         s.fset.Position(literal.End()).Line,
		packagePath:     packagePath,
		modulePath:      modulePath,
		decl:            &ast.FuncDecl{Name: ast.NewIdent(name), Type: literal.Type, Body: literal.Body},
		parsedFile:      host.parsedFile,
		paramIndexes:    make(map[string]int),
		synthetic:       true,
		syntheticReason: "closure",
	}
	closure.params = parameterNames(literal.Type.Params)
	for index, param := range closure.params {
		closure.paramIndexes[param] = index
	}
	closure.paramTypes = parameterTypes(s.fset, literal.Type.Params)
	closure.resultParams = resultParameterNames(s.fset, literal.Type.Results)
	closure.localVarTypes = collectLocalVarTypes(s.fset, closure)
	s.registerFunction(closure)
	s.closuresByNode[literal] = closure
	s.closureRanges = append(s.closureRanges, closureRange{
		start: literal.Pos(), end: literal.End(), fn: closure,
	})
	return closure
}

// indexFunctionBindings 预扫每个函数体：变量名 → 可调用绑定目标集合。
// 覆盖 `fn := pkg.Foo`、`fn := localFunc`、`fn := x.Method`（方法值）、
// `fn := func(){...}`（闭包，由 indexClosures 登记）。
func (s *analysisState) indexFunctionBindings() {
	for _, fn := range s.functions {
		if fn.decl == nil || fn.decl.Body == nil || fn.synthetic {
			continue
		}
		ast.Inspect(fn.decl.Body, func(node ast.Node) bool {
			assign, ok := node.(*ast.AssignStmt)
			if !ok || len(assign.Lhs) != len(assign.Rhs) {
				return true
			}
			for index, left := range assign.Lhs {
				ident, ok := left.(*ast.Ident)
				if !ok {
					continue
				}
				if targets := s.bindingTargets(fn, assign.Rhs[index]); len(targets) > 0 {
					if s.functionBindings[fn.id] == nil {
						s.functionBindings[fn.id] = make(map[string][]*function)
					}
					s.functionBindings[fn.id][ident.Name] = targets
				}
			}
			return true
		})
	}
}

// bindingTargets 绑定表达式 → 候选函数集合（方法值/包函数/本地函数/闭包）。
func (s *analysisState) bindingTargets(owner *function, expr ast.Expr) []*function {
	switch node := expr.(type) {
	case *ast.FuncLit:
		if closure := s.closuresByNode[node]; closure != nil {
			return []*function{closure}
		}
	case *ast.Ident:
		return s.candidatesByName(owner, node.Name, "")
	case *ast.SelectorExpr:
		if receiver, ok := node.X.(*ast.Ident); ok {
			if imported, ok := owner.parsedFile.imports[receiver.Name]; ok {
				return uniqueFunctions(s.byPackageName[imported][node.Sel.Name])
			}
			return s.candidatesByName(owner, node.Sel.Name, s.variableTypeName(owner, receiver.Name))
		}
	}
	return nil
}

// candidatesByName 按名称解析候选函数（本包函数或方法）。
func (s *analysisState) candidatesByName(owner *function, name, receiverType string) []*function {
	var candidates []*function
	candidates = append(candidates, s.byPackageName[owner.packagePath][name]...)
	if receiverType != "" {
		candidates = s.matchReceiver(owner, candidates, receiverType)
	}
	return dedupeFunctions(candidates)
}

// matchReceiver 按静态类型过滤方法候选；类型是项目接口时不按接收者过滤
// （接口方法值可能绑定任意实现）。
func (s *analysisState) matchReceiver(owner *function, candidates []*function, typeName string) []*function {
	if typeName == "" {
		return candidates
	}
	base := strings.TrimPrefix(typeName, "*")
	if s.isProjectInterface(owner, base) {
		return candidates
	}
	matched := make([]*function, 0, len(candidates))
	for _, candidate := range candidates {
		if receiverBaseName(candidate.receiver) == base {
			matched = append(matched, candidate)
		}
	}
	return matched
}

func receiverBaseName(receiver string) string {
	return strings.TrimPrefix(receiver, "*")
}

func dedupeFunctions(list []*function) []*function {
	seen := make(map[string]bool, len(list))
	result := make([]*function, 0, len(list))
	for _, fn := range list {
		if fn == nil || seen[fn.id] {
			continue
		}
		seen[fn.id] = true
		result = append(result, fn)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].id < result[j].id })
	return result
}

func uniqueFunctions(candidates []*function) []*function {
	unique := dedupeFunctions(candidates)
	if len(unique) == 1 {
		return unique
	}
	return nil
}

// unwrapCallFun 剥掉泛型实例化包裹（`Foo[T](x)` / `pkg.Foo[T](x)`）。
func unwrapCallFun(call *ast.CallExpr) ast.Expr {
	fun := call.Fun
	for {
		switch node := fun.(type) {
		case *ast.IndexExpr:
			fun = node.X
		case *ast.IndexListExpr:
			fun = node.X
		default:
			return fun
		}
	}
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	negative := value < 0
	if negative {
		value = -value
	}
	digits := make([]byte, 0, 12)
	for value > 0 {
		digits = append(digits, byte('0'+value%10))
		value /= 10
	}
	if negative {
		digits = append(digits, '-')
	}
	for i, j := 0, len(digits)-1; i < j; i, j = i+1, j-1 {
		digits[i], digits[j] = digits[j], digits[i]
	}
	return string(digits)
}

// parameterTypes 参数名 → 类型名渲染。
func parameterTypes(fset *token.FileSet, fields *ast.FieldList) map[string]string {
	types := make(map[string]string)
	if fields == nil {
		return types
	}
	for _, field := range fields.List {
		if len(field.Names) == 0 || field.Type == nil {
			continue
		}
		typeName := formatNode(fset, field.Type)
		for _, name := range field.Names {
			types[name.Name] = typeName
		}
	}
	return types
}

// resultParameterNames 命名返回值参数名（bare return 污点读取）。
func resultParameterNames(fset *token.FileSet, fields *ast.FieldList) []string {
	if fields == nil {
		return nil
	}
	var names []string
	for _, field := range fields.List {
		if len(field.Names) == 0 {
			names = append(names, "")
			continue
		}
		for _, name := range field.Names {
			names = append(names, name.Name)
		}
	}
	return names
}
