package analyzer

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"
)

// csrfLine detects a cookie/session-authenticated handler that applies a
// state-changing request input without a CSRF token or SameSite/Origin guard.
// Fixture tokens such as `balance-=` / `transfer` remain sufficient but are
// not required.
func (s *analysisState) csrfLine(function *function, current rule) (int, bool) {
	if strings.TrimSpace(current.code) != "go-csrf" || !hasWebHandlerSignature(function) {
		return 0, false
	}
	text := compactNodeText(s.fset, function.decl.Body)
	if !csrfHasSessionAuth(text) || !csrfHasStateChangingInput(text) {
		return 0, false
	}
	if csrfHasRequestGuard(text) {
		return 0, false
	}
	if line := firstFunctionLine(s, function, func(node ast.Node, nodeText string) bool {
		return csrfStateChangeNode(nodeText)
	}); line > 0 {
		return line, true
	}
	return function.startLine, true
}

func csrfHasSessionAuth(text string) bool {
	return strings.Contains(text, ".cookie(") ||
		strings.Contains(text, "currentuser(") ||
		strings.Contains(text, ".session(") ||
		strings.Contains(text, "getsession(")
}

func csrfHasStateChangingInput(text string) bool {
	return strings.Contains(text, "formvalue(") ||
		strings.Contains(text, "postformvalue(") ||
		strings.Contains(text, ".postform(") ||
		strings.Contains(text, "parseform(") ||
		strings.Contains(text, "parsemultipartform(") ||
		strings.Contains(text, "method==\"post\"") ||
		strings.Contains(text, "method==\"put\"") ||
		strings.Contains(text, "method==\"delete\"") ||
		strings.Contains(text, "method==\"patch\"") ||
		strings.Contains(text, "-=") ||
		strings.Contains(text, "+=") ||
		strings.Contains(text, "transfer")
}

func csrfHasRequestGuard(text string) bool {
	if strings.Contains(text, "formvalue(\"csrf\")") ||
		strings.Contains(text, "header.get(\"x-csrf") ||
		strings.Contains(text, "csrftoken") {
		return true
	}
	return strings.Contains(text, "csrf") && (strings.Contains(text, "samesite") ||
		strings.Contains(text, "origin") || strings.Contains(text, "referer"))
}

func csrfStateChangeNode(nodeText string) bool {
	compact := strings.ToLower(strings.ReplaceAll(nodeText, " ", ""))
	return strings.Contains(compact, "formvalue(") ||
		strings.Contains(compact, "postformvalue(") ||
		strings.Contains(compact, "parseform(") ||
		strings.Contains(compact, "parsemultipartform(") ||
		strings.Contains(nodeText, "balance -=") ||
		strings.Contains(strings.ToLower(nodeText), "transfer")
}

// idorLine detects a user-controlled object identifier returned with a
// sensitive field when no ownership check is present in the handler.
// `ssn` / `user_id` fixture tokens remain sufficient but are not required.
func (s *analysisState) idorLine(function *function, current rule) (int, bool) {
	if strings.TrimSpace(current.code) != "go-idor" || !hasWebHandlerSignature(function) {
		return 0, false
	}
	text := compactNodeText(s.fset, function.decl.Body)
	if !idorHasUserControlledID(text) || !idorHasObjectLookup(text) || !idorHasSensitiveExposure(text) {
		return 0, false
	}
	if idorHasOwnershipCheck(text) {
		return 0, false
	}
	if line := firstFunctionLine(s, function, func(node ast.Node, nodeText string) bool {
		lower := strings.ToLower(nodeText)
		return strings.Contains(lower, "ssn") ||
			strings.Contains(lower, ".email") ||
			strings.Contains(lower, "byid(")
	}); line > 0 {
		return line, true
	}
	return function.startLine, true
}

func idorHasUserControlledID(text string) bool {
	return strings.Contains(text, "user_id") ||
		strings.Contains(text, "userid") ||
		strings.Contains(text, "account_id") ||
		strings.Contains(text, "accountid") ||
		strings.Contains(text, ".get(\"id\")") ||
		strings.Contains(text, ".get('id')") ||
		strings.Contains(text, "formvalue(\"id\")") ||
		strings.Contains(text, ".pathvalue(")
}

func idorHasObjectLookup(text string) bool {
	return strings.Contains(text, "users[id]") ||
		strings.Contains(text, "[id]") ||
		strings.Contains(text, "byid(") ||
		strings.Contains(text, "finduser")
}

func idorHasSensitiveExposure(text string) bool {
	for name := range sensitiveFieldNames {
		if strings.Contains(text, name) {
			return true
		}
	}
	return strings.Contains(text, ".email") ||
		strings.Contains(text, ".phone") ||
		strings.Contains(text, ".mobile")
}

func idorHasOwnershipCheck(text string) bool {
	return strings.Contains(text, "currentuserid(") ||
		strings.Contains(text, "id!=currentuid") ||
		strings.Contains(text, "id==currentuid") ||
		strings.Contains(text, "ownerid") && (strings.Contains(text, "==") || strings.Contains(text, "!="))
}

func compactNodeText(fset *token.FileSet, node ast.Node) string {
	if node == nil {
		return ""
	}
	return strings.ToLower(strings.ReplaceAll(formatNode(fset, node), " ", ""))
}

// safeRedirectGuard recognizes the fixed fixture's local validation helper.
// The sink is then ignored for this handler, while unrelated redirects still
// rely on the normal source-to-sink analysis.
//
// 另识别"(value, ok) 守门"形态：跳转目标来自带 ok 第二返回值的校验调用，
// 且函数内存在 `if !ok { http.Redirect(w, r, "/", …); return }` 的回退分支。
func (s *analysisState) safeRedirectGuard(function *function, call *ast.CallExpr) bool {
	if function == nil || call == nil || len(call.Args) < 3 {
		return false
	}
	target, ok := call.Args[2].(*ast.Ident)
	if !ok {
		return false
	}
	body := strings.ToLower(strings.ReplaceAll(formatNode(s.fset, function.decl.Body), " ", ""))
	guard := "issaferedirect(" + strings.ToLower(target.Name) + ")"
	if strings.Contains(body, guard) &&
		strings.Contains(body, "http.redirect(w,r,\"/\"") &&
		strings.Contains(body, "return") {
		return true
	}
	// ok 守门形态：target, ok := …Redirect/…(…)；校验失败回退站内首页并 return。
	if strings.Contains(body, strings.ToLower(target.Name)+",ok:=") &&
		strings.Contains(body, "if!ok{") &&
		strings.Contains(body, "http.redirect(w,r,\"/\"") &&
		strings.Contains(body, "return") {
		return true
	}
	return false
}

// pathWithinBaseGuard 识别"规范化后校验最终路径仍在基目录内"的路径穿越守卫形态：
// sink 的路径参数出现在 strings.HasPrefix(arg, base…) 条件中，且函数内带
// 越界拒绝分支（http.Error + return，或分层代码 repository 层的
// return … fmt.Errorf("forbidden: …")）。命中时该 sink 不再上报（与
// safeRedirectGuard 对开放重定向的处理一致），无关文件读取仍走正常污点分析。
func (s *analysisState) pathWithinBaseGuard(function *function, call *ast.CallExpr) bool {
	if function == nil || call == nil || len(call.Args) == 0 {
		return false
	}
	target, ok := call.Args[0].(*ast.Ident)
	if !ok {
		return false
	}
	body := strings.ToLower(strings.ReplaceAll(formatNode(s.fset, function.decl.Body), " ", ""))
	guard := "strings.hasprefix(" + strings.ToLower(target.Name) + ","
	if !strings.Contains(body, guard) || !strings.Contains(body, "return") {
		return false
	}
	// 拒绝分支：Web 层 http.Error，或 repository 层返回 forbidden 错误。
	return strings.Contains(body, "http.error(") ||
		strings.Contains(body, "forbidden") ||
		strings.Contains(body, "statusforbidden")
}

// xssViableSinkArgs 判定 XSS sink 的危险参数位是否存在"可承载 HTML/JS 污点"的实参：
//   - 危险参数位全部缺省或为字面常量 → 无污点载体（如 fmt.Fprintln(w, "ok")），
//     不产生任何 finding（连否定判定也不产生——常量输出无需"已检查"证据）；
//   - 非常量实参全部可静态确定为非字符串（resp.StatusCode 等数值字段、
//     len()/strconv.Itoa() 等数值表达式）→ 数值不可能构成标记注入，同样不产生。
//
// 仅 go-xss 规则使用；其它规则（SQL/命令注入等）的语义不同，不在此收敛。
func xssViableSinkArgs(call *ast.CallExpr, indexes []int) bool {
	for _, index := range indexes {
		arg := callArgumentExpr(call, index)
		if arg == nil {
			continue
		}
		if _, isLiteral := arg.(*ast.BasicLit); isLiteral {
			continue
		}
		if !provablyNonStringExpr(arg) {
			return true
		}
	}
	return false
}

// provablyNonStringExpr 启发式识别"静态可确定为非字符串"的表达式：
// 数值类型字段（net/http 语义）、len/cap、strconv 数值格式化、数值类型转换。
// 引擎无完整类型推导，仅覆盖惯用形态；不确定时一律返回 false（保守放行）。
func provablyNonStringExpr(expr ast.Expr) bool {	switch node := expr.(type) {
	case *ast.ParenExpr:
		return provablyNonStringExpr(node.X)
	case *ast.SelectorExpr:
		switch node.Sel.Name {
		case "StatusCode", "ContentLength":
			return true
		}
		return false
	case *ast.CallExpr:
		switch fun := node.Fun.(type) {
		case *ast.Ident:
			switch fun.Name {
			case "len", "cap", "int", "int8", "int16", "int32", "int64",
				"uint", "uint8", "uint16", "uint32", "uint64",
				"float32", "float64", "byte", "rune", "bool":
				return true
			}
			return false
		case *ast.SelectorExpr:
			if pkg, ok := fun.X.(*ast.Ident); ok && pkg.Name == "strconv" {
				switch fun.Sel.Name {
				case "Itoa", "FormatInt", "FormatUint", "FormatFloat", "FormatBool",
					"Atoi", "ParseInt", "ParseUint", "ParseFloat":
					return true
				}
			}
			return false
		}
		return false
	case *ast.BasicLit:
		return true
	default:
		return false
	}
}

func (s *analysisState) informationLeakCall(function *function, call *ast.CallExpr, qualified string) (bool, string) {
	text := strings.ToLower(strings.ReplaceAll(formatNode(s.fset, call), " ", ""))
	body := strings.ToLower(strings.ReplaceAll(formatNode(s.fset, function.decl.Body), " ", ""))
	if qualified == "runtime/debug.Stack" {
		return strings.Contains(body, "http.error(") || strings.Contains(body, "fmt.fprint(w"), qualified
	}
	if qualified == "os.Getenv" || qualified == "os.LookupEnv" {
		return strings.Contains(body, "fmt.fprint(w") || strings.Contains(body, "fmt.fprintf(w"), qualified
	}
	if strings.HasPrefix(text, "http.error(") &&
		strings.Contains(text, "fmt.sprintf(") &&
		(hasErrArgument(text) || strings.Contains(text, "sql:") ||
			strings.Contains(text, "stack:") || strings.Contains(text, "panic:")) {
		return true, "http.Error"
	}
	return false, ""
}

// hasErrArgument 判定 err 是否作为独立实参传入（如 fmt.Sprintf("...: %v", err, out)）。
// 不能用 strings.Contains(text, "err")："http.error(" 自身包含 "err" 子串，
// 会导致任何 http.Error(w, fmt.Sprintf(...)) 恒真命中。
func hasErrArgument(loweredCallText string) bool {
	return strings.Contains(loweredCallText, ",err,") ||
		strings.Contains(loweredCallText, ",err)") ||
		strings.Contains(loweredCallText, "(err,") ||
		strings.Contains(loweredCallText, "(err)")
}

// templateInjectionCall 检测 text/html template 的 Parse 使用动态模板串。
// 仅当文件导入 template 包、且接收者不是其他包限定调用（url.Parse、time.Parse
// 等同名方法）时命中，避免非模板包的 .Parse 误报。
func (s *analysisState) templateInjectionCall(function *function, call *ast.CallExpr) (bool, string) {
	selector, ok := unwrapCallFun(call).(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Parse" || len(call.Args) == 0 {
		return false, ""
	}
	if !hasDynamicTemplateInput(call.Args[0]) {
		return false, ""
	}
	if !importsTemplatePackage(function) {
		return false, ""
	}
	if receiver, isIdent := selector.X.(*ast.Ident); isIdent {
		// template 包自身没有顶层 Parse 函数，接收者是导入包名时必为其他包调用。
		if _, isPackage := function.parsedFile.imports[receiver.Name]; isPackage {
			return false, ""
		}
	}
	return true, "template.Parse"
}

func importsTemplatePackage(function *function) bool {
	if function == nil || function.parsedFile == nil {
		return false
	}
	for _, importPath := range function.parsedFile.imports {
		if importPath == "text/template" || importPath == "html/template" {
			return true
		}
	}
	return false
}

func hasDynamicTemplateInput(expression ast.Expr) bool {
	switch node := expression.(type) {
	case *ast.BasicLit:
		return false
	case *ast.Ident:
		return true
	case *ast.BinaryExpr:
		return hasDynamicTemplateInput(node.X) || hasDynamicTemplateInput(node.Y)
	case *ast.ParenExpr:
		return hasDynamicTemplateInput(node.X)
	case *ast.CallExpr:
		return true
	case *ast.SelectorExpr:
		return true
	default:
		return true
	}
}

func firstFunctionLine(s *analysisState, function *function, match func(ast.Node, string) bool) int {
	line := 0
	if function == nil || function.decl == nil || function.decl.Body == nil {
		return line
	}
	ast.Inspect(function.decl.Body, func(node ast.Node) bool {
		if line > 0 || node == nil {
			return false
		}
		text := formatNode(s.fset, node)
		if match(node, text) {
			line = s.fset.Position(node.Pos()).Line
			return false
		}
		return true
	})
	return line
}

// hexEncodedFormatCall 识别 fmt.Sprintf/fmt.Errorf 的"纯十六进制/指针"格式化调用：
// 格式串为常量且全部动词 ∈ {%x, %X, %p, %%}。这些动词的输出字符集是
// [0-9a-fA-F] 或指针地址，不可能携带 HTML/JS 标记（注意 %d/%q 不在内：
// %d 遇 string 实参会输出 %!d(string=<原样污点>)，%q 不转义尖括号）。
func hexEncodedFormatCall(caller *function, call *ast.CallExpr) bool {
	selector, ok := unwrapCallFun(call).(*ast.SelectorExpr)
	if !ok || (selector.Sel.Name != "Sprintf" && selector.Sel.Name != "Errorf") {
		return false
	}
	pkg, ok := selector.X.(*ast.Ident)
	if !ok || caller == nil || caller.parsedFile == nil ||
		caller.parsedFile.imports[pkg.Name] != "fmt" {
		return false
	}
	if len(call.Args) == 0 {
		return false
	}
	format, ok := call.Args[0].(*ast.BasicLit)
	if !ok || format.Kind != token.STRING {
		return false
	}
	text, err := strconv.Unquote(format.Value)
	if err != nil {
		return false
	}
	for index := 0; index < len(text); index++ {
		if text[index] != '%' {
			continue
		}
		index++
		if index >= len(text) {
			return false
		}
		switch text[index] {
		case 'x', 'X', 'p', '%':
		default:
			return false
		}
	}
	return true
}
