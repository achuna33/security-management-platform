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
	// structEmbeddings 结构体嵌入类型表：packagePath -> typeName -> 嵌入类型名列表
	//（嵌入字段无 Names，类型表达式即字段名），支撑提升方法与嵌入字段链解析。
	structEmbeddings map[string]map[string][]string
}

func (s *analysisState) indexTypeDecls(files []*parsedFile) {
	s.typeDecls = &typeIndex{
		byPackage:        make(map[string]map[string]bool),
		structFields:     make(map[string]map[string]map[string]string),
		structEmbeddings: make(map[string]map[string][]string),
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
// 解析时经字段声明所在文件的 imports 归一为导入路径限定名）；
// 无 Names 的嵌入字段登记到嵌入类型表（提升方法/嵌入字段链的解析依据）。
func (s *analysisState) indexStructFields(packagePath, typeName string, structType *ast.StructType) {
	if structType == nil || structType.Fields == nil {
		return
	}
	if s.typeDecls.structFields[packagePath] == nil {
		s.typeDecls.structFields[packagePath] = make(map[string]map[string]string)
	}
	if s.typeDecls.structEmbeddings[packagePath] == nil {
		s.typeDecls.structEmbeddings[packagePath] = make(map[string][]string)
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
		fieldTypeName := formatNode(token.NewFileSet(), field.Type)
		if len(field.Names) == 0 {
			// 嵌入字段：类型表达式即字段名；数组/指针包裹的嵌入（嵌入非类型名
			// 表达式）不合 Go 语法，这里只认 Ident/限定名/指针三类基础形态。
			embedded := embeddedTypeBaseName(field.Type)
			if embedded != "" {
				s.typeDecls.structEmbeddings[packagePath][typeName] =
					append(s.typeDecls.structEmbeddings[packagePath][typeName], embedded)
			}
			continue
		}
		for _, name := range field.Names {
			fields[name.Name] = fieldTypeName
		}
	}
}

// embeddedTypeBaseName 嵌入字段类型的基础名（`*pb.Base` → "pb.Base"，
// `pb.Base` → "pb.Base"，`Base` → "Base"；其余形态返回空串）。
func embeddedTypeBaseName(expr ast.Expr) string {
	switch node := expr.(type) {
	case *ast.StarExpr:
		return embeddedTypeBaseName(node.X)
	case *ast.Ident:
		return node.Name
	case *ast.SelectorExpr:
		return formatNode(token.NewFileSet(), node)
	}
	return ""
}

// structFieldType 查询结构体字段的静态类型名（typeName 去指针后的简单名/限定名均可；
// 直属字段未命中时沿嵌入链深查——`s.Embedded.Field` 经嵌入得到的字段链可解析）。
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
	if fields := s.typeDecls.structFields[packagePath]; fields != nil {
		if decls := fields[base]; decls != nil {
			if found, ok := decls[fieldName]; ok {
				return found
			}
		}
	}
	// 直属字段未命中：沿嵌入链查找（visited 环保护 + 深度帽防组合爆炸）。
	return s.embeddedFieldType(caller, packagePath, base, fieldName, map[string]bool{}, 0)
}

// maxEmbeddedLookupDepth 嵌入链查找深度帽：多级嵌入超过该深度视为不可解析
//（真实代码嵌入链极少超过 3 层，帽值取保守上限防病态构造组合爆炸）。
const maxEmbeddedLookupDepth = 8

// embeddedFieldType 沿嵌入链查找字段类型；visited 防止嵌入环
//（type A struct{ B }; type B struct{ A }）导致无限展开。
// 同包嵌入直接查表；限定名嵌入（pb.UnimplementedXxx）的限定段按调用方
// imports 归一，归一失败放弃该分支（不猜测包路径）。
func (s *analysisState) embeddedFieldType(
	caller *function,
	packagePath, typeName, fieldName string,
	visited map[string]bool,
	depth int,
) string {
	key := packagePath + "/" + typeName
	if depth >= maxEmbeddedLookupDepth || visited[key] || s.typeDecls == nil {
		return ""
	}
	visited[key] = true
	embeddings := s.typeDecls.structEmbeddings[packagePath]
	if embeddings == nil {
		return ""
	}
	for _, embedded := range embeddings[typeName] {
		embeddedBase := strings.TrimPrefix(embedded, "*")
		embeddedPackage, embeddedName := packagePath, embeddedBase
		if index := strings.LastIndex(embeddedBase, "."); index >= 0 {
			alias, name := embeddedBase[:index], embeddedBase[index+1:]
			if caller != nil && caller.parsedFile != nil {
				if imported, ok := caller.parsedFile.imports[alias]; ok {
					embeddedPackage, embeddedName = imported, name
				} else {
					continue
				}
			} else {
				continue
			}
		}
		// 嵌入字段本身以类型简单名为字段名（`s.Repo`，Repo 为嵌入字段）：
		// 按名命中即返回嵌入类型名，支撑嵌入字段链逐段解析。
		if embeddedBaseName(embedded) == fieldName {
			return embedded
		}
		if fields := s.typeDecls.structFields[embeddedPackage]; fields != nil {
			if decls := fields[embeddedName]; decls != nil {
				if found, ok := decls[fieldName]; ok {
					return found
				}
			}
		}
		if found := s.embeddedFieldType(caller, embeddedPackage, embeddedName, fieldName, visited, depth+1); found != "" {
			return found
		}
	}
	return ""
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

// variableTypeName 变量（参数/局部变量/包级变量）的静态类型名；含 `var x T`、
// `x := T{}` / `x := &T{}` 推导。跨包限定名（如 sql.DB）按原样返回。
// 闭包内引用宿主链变量（`db` 为宿主形参/局部变量）沿 closureHosts 上溯解析。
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
	// 包级变量（`var db *sql.DB`）：按所属包查声明类型表。
	if decls := s.packageVarTypes[caller.packagePath]; decls != nil {
		if typeName := decls[name]; typeName != "" {
			return typeName
		}
	}
	// 闭包合成函数：宿主链上可见的形参/局部变量（捕获引用）。
	for host := s.closureHosts[caller.id]; host != nil; host = s.closureHosts[host.id] {
		if typeName, ok := host.paramTypes[name]; ok && typeName != "" {
			return typeName
		}
		if typeName, ok := host.localVarTypes[name]; ok && typeName != "" {
			return typeName
		}
		if decls := s.packageVarTypes[host.packagePath]; decls != nil {
			if typeName := decls[name]; typeName != "" {
				return typeName
			}
		}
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
// 包级变量持有的函数字面量（`var resolveUser = func(p T){...}`）一并登记——
// GraphQL resolver 等形态只以包级闭包存在，漏登记则整段体不参与分析。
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
	// 包级 var 的函数字面量：宿主为包作用域（无宿主捕获链），仍登记为
	// 独立合成函数，供污点分析与 routes handler 解析使用。
	for _, parsed := range files {
		if !parsedByPath[parsed] {
			continue
		}
		for _, decl := range parsed.ast.Decls {
			generic, ok := decl.(*ast.GenDecl)
			if !ok || generic.Tok != token.VAR {
				continue
			}
			for _, spec := range generic.Specs {
				valueSpec, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for index, value := range valueSpec.Values {
					literal, ok := value.(*ast.FuncLit)
					if !ok || literal.Body == nil || index >= len(valueSpec.Names) {
						continue
					}
					s.registerPackageVarClosure(parsed, valueSpec.Names[index].Name, literal)
				}
			}
		}
	}
	_ = count
	// 捕获集：逐闭包计算自由标识符（宿主链可见、闭包内未定义的名字）。
	for _, fn := range s.functions {
		if fn.syntheticReason != "closure" {
			continue
		}
		s.closureCaptures[fn.id] = closureFreeIdents(fn)
	}
	sort.Slice(s.functions, func(i, j int) bool { return s.functions[i].id < s.functions[j].id })
}

// registerPackageVarClosure 包级 `var name = func(){...}` 的合成函数节点。
func (s *analysisState) registerPackageVarClosure(parsed *parsedFile, name string, literal *ast.FuncLit) {
	if s.closuresByNode[literal] != nil {
		return
	}
	packagePath := s.packagePath(parsed.path)
	modulePath, _ := s.moduleForFile(parsed.path)
	line := s.fset.Position(literal.Pos()).Line
	signature := formatNode(s.fset, literal.Type)
	id := "go:" + packagePath + "#" + name + strings.TrimSpace(signature)
	closure := &function{
		id:              id,
		name:            name,
		signature:       "func " + strings.TrimSpace(signature),
		file:            parsed.path,
		startLine:       line,
		endLine:         s.fset.Position(literal.End()).Line,
		packagePath:     packagePath,
		modulePath:      modulePath,
		decl:            &ast.FuncDecl{Name: ast.NewIdent(name), Type: literal.Type, Body: literal.Body},
		parsedFile:      parsed,
		paramIndexes:    make(map[string]int),
		synthetic:       true,
		syntheticReason: "package_var_func",
	}
	closure.params = parameterNames(literal.Type.Params)
	closure.variadic = variadicParams(literal.Type.Params)
	for index, param := range closure.params {
		closure.paramIndexes[param] = index
	}
	closure.paramTypes = parameterTypes(s.fset, literal.Type.Params)
	closure.resultParams = resultParameterNames(s.fset, literal.Type.Results)
	closure.localVarTypes = collectLocalVarTypes(s.fset, closure)
	s.registerFunction(closure)
	s.closuresByNode[literal] = closure
}

// predeclaredIdentNames Go 预声明标识符（类型/常量/内置函数），不作为自由变量参与捕获。
var predeclaredIdentNames = map[string]bool{
	"bool": true, "byte": true, "complex64": true, "complex128": true,
	"error": true, "float32": true, "float64": true,
	"int": true, "int8": true, "int16": true, "int32": true, "int64": true,
	"rune": true, "string": true, "uint": true, "uint8": true, "uint16": true,
	"uint32": true, "uint64": true, "uintptr": true, "true": true, "false": true,
	"iota": true, "nil": true, "any": true, "comparable": true,
	"append": true, "cap": true, "clear": true, "close": true, "complex": true,
	"copy": true, "delete": true, "imag": true, "len": true, "make": true,
	"max": true, "min": true, "new": true, "panic": true, "print": true,
	"println": true, "real": true, "recover": true,
}

// closureFreeIdents 闭包体的自由标识符集（捕获分析）：
//   - 定义集只覆盖闭包自身直接作用域（嵌套闭包体内的 := 不遮蔽外层捕获名）；
//   - 使用集含嵌套闭包体内的自由名字（传递捕获：内层需要的名字必须先进入
//     外层闭包的污点状态，宿主链才能逐层接力）；
//   - SelectorExpr 只取 base 表达式（Sel 是字段/方法名），复合字面量的类型名、
//     KV 的字段名按保守口径计入自由集（多播种无害，缺播种才漏）。
func closureFreeIdents(fn *function) map[string]bool {
	free := make(map[string]bool)
	if fn == nil || fn.decl == nil || fn.decl.Body == nil {
		return free
	}
	defined := make(map[string]bool)
	for _, param := range fn.params {
		defined[param] = true
	}
	ast.Inspect(fn.decl.Body, func(node ast.Node) bool {
		switch current := node.(type) {
		case *ast.FuncLit:
			return false
		case *ast.AssignStmt:
			if current.Tok == token.DEFINE {
				for _, left := range current.Lhs {
					if ident, ok := left.(*ast.Ident); ok {
						defined[ident.Name] = true
					}
				}
			}
		case *ast.DeclStmt:
			if generic, ok := current.Decl.(*ast.GenDecl); ok {
				for _, spec := range generic.Specs {
					if valueSpec, ok := spec.(*ast.ValueSpec); ok {
						for _, name := range valueSpec.Names {
							defined[name.Name] = true
						}
					}
				}
			}
		case *ast.RangeStmt:
			if current.Tok == token.DEFINE {
				if ident, ok := current.Key.(*ast.Ident); ok {
					defined[ident.Name] = true
				}
				if ident, ok := current.Value.(*ast.Ident); ok {
					defined[ident.Name] = true
				}
			}
		case *ast.TypeSwitchStmt:
			if assign, ok := current.Assign.(*ast.AssignStmt); ok && assign.Tok == token.DEFINE {
				for _, left := range assign.Lhs {
					if ident, ok := left.(*ast.Ident); ok {
						defined[ident.Name] = true
					}
				}
			}
		}
		return true
	})
	collectFreeIdents(fn.decl.Body, defined, free)
	return free
}

// collectFreeIdents 收集节点树中的自由标识符（SelectorExpr 只下钻 base；
// 嵌套 FuncLit 子树一并收集——传递捕获需要名字在外层污点状态可见）。
func collectFreeIdents(node ast.Node, defined, free map[string]bool) {
	ast.Inspect(node, func(current ast.Node) bool {
		switch node := current.(type) {
		case *ast.SelectorExpr:
			collectFreeIdents(node.X, defined, free)
			return false
		case *ast.Ident:
			// 空白标识符不是变量，不参与捕获。
			if node.Name != "_" && !defined[node.Name] && !predeclaredIdentNames[node.Name] {
				free[node.Name] = true
			}
		}
		return true
	})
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
	closure.variadic = variadicParams(literal.Type.Params)
	for index, param := range closure.params {
		closure.paramIndexes[param] = index
	}
	closure.paramTypes = parameterTypes(s.fset, literal.Type.Params)
	closure.resultParams = resultParameterNames(s.fset, literal.Type.Results)
	closure.localVarTypes = collectLocalVarTypes(s.fset, closure)
	s.registerFunction(closure)
	// 捕获传播（缺陷2）：记录闭包 → 直接外层函数的宿主关系，捕获集在
	// indexClosures 收尾统一计算（此时嵌套闭包均已登记）。
	s.closureHosts[closure.id] = host
	s.closuresByNode[literal] = closure
	// 区间取闭包"体"而非整个字面量：立即调用 `func(){...}()` 的 CallExpr
	// 起点在 func 关键字处，归宿主所有（宿主据此前门解析调用目标并传播实参）；
	// 体内的节点仍归闭包，避免 sink 被两个上下文重复判定。
	s.closureRanges = append(s.closureRanges, closureRange{
		start: literal.Body.Pos(), end: literal.Body.End(), fn: closure,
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
// （接口方法值可能绑定任意实现）；直属方法未命中时回退嵌入链提升方法。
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
	if len(matched) > 0 {
		return matched
	}
	return s.promotedMethodCandidates(owner, base, methodNameOfCandidates(candidates))
}

// methodNameOfCandidates 候选集共享的方法名（候选为空或名称不一致返回空串，
// 供提升方法回退时定位目标方法名）。
func methodNameOfCandidates(candidates []*function) string {
	name := ""
	for _, candidate := range candidates {
		if candidate == nil {
			continue
		}
		if name == "" {
			name = candidate.name
			continue
		}
		if name != candidate.name {
			return ""
		}
	}
	return name
}

func receiverBaseName(receiver string) string {
	return strings.TrimPrefix(receiver, "*")
}

// promotedMethodCandidates 沿嵌入链查找提升方法候选（typeIndex 嵌入表 + 方法集
// 索引，按嵌入类型简单名匹配接收者）。BFS 逐层展开，先到先得：最近嵌入层
// 命中即停（Go 提升规则中浅层遮蔽深层），visited 环保护防嵌入环无限展开。
func (s *analysisState) promotedMethodCandidates(caller *function, typeName, methodName string) []*function {
	if s.typeDecls == nil || caller == nil || methodName == "" {
		return nil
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
	visited := map[string]bool{}
	queue := []embeddedNode{{packagePath: packagePath, name: base}}
	for depth := 0; len(queue) > 0 && depth < maxEmbeddedLookupDepth; depth++ {
		var next []embeddedNode
		var promoted []*function
		for _, node := range queue {
			key := node.packagePath + "/" + node.name
			if visited[key] {
				continue
			}
			visited[key] = true
			embeddings := s.typeDecls.structEmbeddings[node.packagePath]
			if embeddings == nil {
				continue
			}
			for _, embedded := range embeddings[node.name] {
				embeddedBase := strings.TrimPrefix(embedded, "*")
				embeddedPackage, embeddedName := node.packagePath, embeddedBase
				if index := strings.LastIndex(embeddedBase, "."); index >= 0 {
					alias, name := embeddedBase[:index], embeddedBase[index+1:]
					if caller.parsedFile != nil {
						if imported, ok := caller.parsedFile.imports[alias]; ok {
							embeddedPackage, embeddedName = imported, name
						} else {
							continue
						}
					} else {
						continue
					}
				}
				// 嵌入类型自身声明的方法即提升方法（接收者简单名匹配，跨包成立）。
				for _, candidate := range dedupeFunctions(s.methodsByName[methodName]) {
					if receiverBaseName(candidate.receiver) == embeddedName {
						promoted = append(promoted, candidate)
					}
				}
				next = append(next, embeddedNode{packagePath: embeddedPackage, name: embeddedName})
			}
		}
		if len(promoted) > 0 {
			return dedupeFunctions(promoted)
		}
		queue = next
	}
	return nil
}

// embeddedNode 嵌入链遍历节点（包路径 + 类型简单名）。
type embeddedNode struct {
	packagePath string
	name        string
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

// variadicParams 形参表是否变参（末位字段的类型为 `...T` 的 Ellipsis 节点）。
func variadicParams(fields *ast.FieldList) bool {
	if fields == nil || len(fields.List) == 0 {
		return false
	}
	_, variadic := fields.List[len(fields.List)-1].Type.(*ast.Ellipsis)
	return variadic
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
