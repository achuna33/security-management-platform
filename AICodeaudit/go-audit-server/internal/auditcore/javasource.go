package auditcore

import (
	"regexp"
	"strings"
)

// Java 源码轻量扫描器:提取包名、类声明层级与方法块(名/参数类型/返回类型/源文本)。
//
// Java 侧用 JavaParser 做全量 AST 解析(DefaultCodeParser);Go 无对等库,
// 此处以「注释/字符串掩码 + 类栈 + 方法头启发式 + 花括号配对」覆盖常规源码形态,
// 作为归档回退取码的实现(接缝说明见 go-audit-server/README.md)。

// JavaMethodInfo 源码方法信息(对应 Java CodeParser.MethodInfo 的取码子集)。
type JavaMethodInfo struct {
	// Name 源码方法名;构造函数记为 <init>。
	Name string
	// ParamTypes 参数源码类型(如 "java.lang.String"、"List<String>")。
	ParamTypes []string
	// ReturnType 返回类型源码形式;构造函数为空。
	ReturnType string
	// Block 完整方法块(含修饰符到闭括号)。
	Block string
	// OwnerClass 宿主类二进制 FQN(内部类用 $ 链,如 com.x.Outer$Inner)。
	OwnerClass string
}

// JavaSourceParse 单个编译单元的解析结果。
type JavaSourceParse struct {
	PackageName string
	// ClassName 顶层类 FQN(package.TopLevel)。
	ClassName string
	Methods   []JavaMethodInfo
}

var (
	javaPackagePattern = regexp.MustCompile(`(?m)^[ \t]*package[ \t]+([A-Za-z_][A-Za-z0-9_.]*)[ \t]*;`)
	javaClassDecl      = regexp.MustCompile(`\b(?:class|interface|enum|record)\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	javaIdentifier     = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)
)

var javaModifiers = map[string]bool{
	"public": true, "private": true, "protected": true, "static": true,
	"final": true, "abstract": true, "synchronized": true, "native": true,
	"default": true, "strictfp": true, "transient": true, "volatile": true,
	"sealed": true,
}

// javaFlowKeywords 头部末 token 为这些关键字时是表达式/语句,不是方法声明。
var javaFlowKeywords = map[string]bool{
	"return": true, "new": true, "throw": true, "else": true, "do": true,
	"case": true, "assert": true, "instanceof": true, "extends": true,
	"implements": true, "import": true, "package": true, "yield": true,
}

// javaControlKeywords '(' 前为这些关键字的控制流,排除出方法候选。
var javaControlKeywords = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true,
	"synchronized": true, "return": true, "new": true, "do": true, "else": true,
	"try": true, "case": true, "assert": true, "throw": true,
}

// maskJavaSource 将注释与字符串/字符字面量内容替换为空格(保留长度与换行);
// 结构扫描全部在掩码文本上进行,方法块文本仍从原文切片。
func maskJavaSource(source string) string {
	masked := []byte(source)
	i := 0
	for i < len(masked) {
		c := masked[i]
		switch {
		case c == '/' && i+1 < len(masked) && masked[i+1] == '/':
			for i < len(masked) && masked[i] != '\n' {
				masked[i] = ' '
				i++
			}
		case c == '/' && i+1 < len(masked) && masked[i+1] == '*':
			masked[i], masked[i+1] = ' ', ' '
			i += 2
			for i < len(masked) && !(masked[i] == '*' && i+1 < len(masked) && masked[i+1] == '/') {
				if masked[i] != '\n' {
					masked[i] = ' '
				}
				i++
			}
			if i+1 < len(masked) {
				masked[i], masked[i+1] = ' ', ' '
				i += 2
			}
		case c == '"':
			masked[i] = ' '
			i++
			for i < len(masked) && masked[i] != '"' {
				if masked[i] == '\\' && i+1 < len(masked) {
					masked[i] = ' '
					i++
				}
				if i < len(masked) && masked[i] != '\n' {
					masked[i] = ' '
				}
				i++
			}
			if i < len(masked) {
				masked[i] = ' '
				i++
			}
		case c == '\'':
			masked[i] = ' '
			i++
			for i < len(masked) && masked[i] != '\'' {
				if masked[i] == '\\' && i+1 < len(masked) {
					masked[i] = ' '
					i++
				}
				if i < len(masked) && masked[i] != '\n' {
					masked[i] = ' '
				}
				i++
			}
			if i < len(masked) {
				masked[i] = ' '
				i++
			}
		default:
			i++
		}
	}
	return string(masked)
}

// ParseJavaSource 扫描 Java 源文本,提取顶层类 FQN 与方法清单。
func ParseJavaSource(source string) *JavaSourceParse {
	masked := maskJavaSource(source)
	parse := &JavaSourceParse{}
	if m := javaPackagePattern.FindStringSubmatch(masked); m != nil {
		parse.PackageName = m[1]
	}

	type classFrame struct {
		name    string
		binary  string
		isClass bool
	}
	var stack []classFrame
	stackPos := 0
	topLevelClass := ""

	enclosingClass := func() *classFrame {
		for i := len(stack) - 1; i >= 0; i-- {
			if stack[i].isClass {
				return &stack[i]
			}
		}
		return nil
	}

	// advanceStack 把花括号栈推进到掩码文本 upto 位置(压/弹帧,类声明判定入帧)。
	advanceStack := func(upto int) {
		for j := stackPos; j < upto && j < len(masked); j++ {
			switch masked[j] {
			case '{':
				segment := masked[lastStructBoundary(masked, j)+1 : j]
				if m := javaClassDecl.FindStringSubmatch(segment); m != nil {
					parent := ""
					if enclosing := enclosingClass(); enclosing != nil {
						parent = enclosing.binary
					}
					binary := m[1]
					if parent != "" {
						binary = parent + "$" + m[1]
					} else if parse.PackageName != "" {
						binary = parse.PackageName + "." + m[1]
					}
					if parent == "" && topLevelClass == "" {
						topLevelClass = binary
					}
					stack = append(stack, classFrame{name: m[1], binary: binary, isClass: true})
				} else {
					stack = append(stack, classFrame{})
				}
			case '}':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			}
		}
		if upto > stackPos {
			stackPos = upto
		}
	}

	i := 0
	for {
		nextOpen := strings.IndexByte(masked[i:], '(')
		if nextOpen < 0 {
			break
		}
		paren := i + nextOpen

		advanceStack(paren)

		// 前置标识符(方法名候选):取 '(' 紧邻的最后一个标识符
		before := strings.TrimRight(masked[:paren], " \t\n\r")
		identifiers := javaIdentifier.FindAllStringIndex(before, -1)
		if identifiers == nil {
			i = paren + 1
			continue
		}
		idStart, idEnd := identifiers[len(identifiers)-1][0], identifiers[len(identifiers)-1][1]
		if idEnd != len(before) {
			i = paren + 1
			continue // '(' 与标识符之间还有其他字符(如字符串后缀),非声明形态
		}
		name := before[idStart:idEnd]
		if javaControlKeywords[name] || javaModifiers[name] {
			i = paren + 1
			continue
		}
		// 限定形态(Type.foo( / this.foo() / super.foo())是调用/构造链,不是声明
		if idStart > 0 && (before[idStart-1] == '.' || before[idStart-1] == '>') {
			i = paren + 1
			continue
		}

		// 头部段:自上一个结构边界(; { } =)到标识符前
		boundary := lastStructBoundary(before, idStart)
		header := strings.TrimSpace(masked[boundary+1 : idStart])
		if header == "" {
			i = paren + 1
			continue
		}
		ownerSimple := ""
		if enclosing := enclosingClass(); enclosing != nil {
			ownerSimple = enclosing.name
		}
		returnType, isConstructor := splitJavaHeader(header, name, ownerSimple)
		if !isConstructor && returnType == "" {
			i = paren + 1
			continue
		}

		closeIdx := findMatchingCloseParen(masked, paren)
		if closeIdx < 0 {
			break
		}
		// 闭括号后越过 throws 段要求 '{'(抽象/接口方法无体则跳过)。
		// 定位一律正向扫描:TrimSpace 会剪掉尾部空白,按后缀长度反推会错位。
		scan := closeIdx + 1
		for scan < len(masked) && isJavaSpace(masked[scan]) {
			scan++
		}
		if scan < len(masked) && masked[scan] != '{' && strings.HasPrefix(masked[scan:], "throws") {
			if rel := strings.IndexByte(masked[scan:], '{'); rel > 0 {
				scan += rel
			}
		}
		if scan >= len(masked) || masked[scan] != '{' {
			i = closeIdx + 1
			continue
		}
		braceOpen := scan
		braceClose := matchBrace(masked, braceOpen)
		if braceClose < 0 {
			break
		}

		advanceStack(braceOpen) // 方法体入栈(普通帧)

		owner := ""
		if enclosing := enclosingClass(); enclosing != nil {
			owner = enclosing.binary
		}
		methodName := name
		if isConstructor {
			methodName = "<init>"
		}
		blockStart := boundary + 1
		for blockStart < len(source) && isJavaSpace(source[blockStart]) {
			blockStart++
		}
		blockEnd := braceClose + 1
		if blockEnd > len(source) {
			blockEnd = len(source)
		}
		parse.Methods = append(parse.Methods, JavaMethodInfo{
			Name:       methodName,
			ParamTypes: splitJavaParams(masked[paren+1 : closeIdx]),
			ReturnType: returnType,
			Block:      strings.TrimRight(source[blockStart:blockEnd], " \t\n\r"),
			OwnerClass: owner,
		})

		advanceStack(braceClose + 1) // 方法体出栈
		i = braceClose + 1
	}

	parse.ClassName = topLevelClass
	return parse
}

// lastStructBoundary masked[:limit] 内最后一个结构边界字符(; { } =)位置;无则 -1。
func lastStructBoundary(text string, limit int) int {
	boundary := -1
	for _, c := range []byte{';', '{', '}', '='} {
		if pos := strings.LastIndexByte(text[:limit], c); pos > boundary {
			boundary = pos
		}
	}
	return boundary
}

// splitJavaHeader 头部剥注解/修饰符,返回(返回类型, 是否构造函数)。
// 构造函数:无类型 token 且方法名等于宿主类简单名。
func splitJavaHeader(header, methodName, ownerSimple string) (string, bool) {
	tokens := strings.Fields(header)
	var typeTokens []string
	inAnnotationArgs := false
	for _, token := range tokens {
		if inAnnotationArgs {
			if strings.Contains(token, ")") {
				inAnnotationArgs = false
			}
			continue
		}
		if strings.HasPrefix(token, "@") {
			if strings.Contains(token, "(") && !strings.Contains(token, ")") {
				inAnnotationArgs = true
			}
			continue
		}
		if javaModifiers[token] {
			continue
		}
		typeTokens = append(typeTokens, token)
	}
	// 方法级泛型参数 <T> 前缀丢弃
	if len(typeTokens) > 0 && strings.HasPrefix(typeTokens[0], "<") && strings.HasSuffix(typeTokens[0], ">") {
		typeTokens = typeTokens[1:]
	}
	if len(typeTokens) == 0 {
		return "", methodName == ownerSimple && ownerSimple != ""
	}
	merged := mergeGenericTokens(typeTokens)
	if merged == "" {
		return "", methodName == ownerSimple && ownerSimple != ""
	}
	// 表达式尾巴(return/new/throw 等)出现在类型位 → 不是方法声明
	lastToken := typeTokens[len(typeTokens)-1]
	if javaFlowKeywords[lastToken] {
		return "", false
	}
	return merged, false
}

// mergeGenericTokens 将跨空格的泛型 token 合并回单一类型串("Map<String," + "String>" → "Map<String, String>")。
func mergeGenericTokens(tokens []string) string {
	var out []string
	depth := 0
	current := ""
	for _, token := range tokens {
		if current == "" {
			current = token
		} else {
			current += " " + token
		}
		depth += strings.Count(token, "<") - strings.Count(token, ">")
		if depth <= 0 {
			out = append(out, current)
			current = ""
			depth = 0
		}
	}
	if current != "" {
		out = append(out, current)
	}
	return strings.Join(out, " ")
}

// splitJavaParams 顶层逗号切分参数段,提取每个参数的类型。
func splitJavaParams(paramsPart string) []string {
	paramsPart = strings.TrimSpace(paramsPart)
	if paramsPart == "" {
		return nil
	}
	var params []string
	depthAngle, depthParen, depthBracket, depthBrace := 0, 0, 0, 0
	current := strings.Builder{}
	for _, c := range paramsPart {
		switch c {
		case '<':
			depthAngle++
		case '>':
			if depthAngle > 0 {
				depthAngle--
			}
		case '(':
			depthParen++
		case ')':
			if depthParen > 0 {
				depthParen--
			}
		case '[':
			depthBracket++
		case ']':
			if depthBracket > 0 {
				depthBracket--
			}
		case '{':
			depthBrace++
		case '}':
			if depthBrace > 0 {
				depthBrace--
			}
		case ',':
			if depthAngle == 0 && depthParen == 0 && depthBracket == 0 && depthBrace == 0 {
				if segment := strings.TrimSpace(current.String()); segment != "" {
					params = append(params, javaParamType(segment))
				}
				current.Reset()
				continue
			}
		}
		current.WriteRune(c)
	}
	if segment := strings.TrimSpace(current.String()); segment != "" {
		params = append(params, javaParamType(segment))
	}
	return params
}

// javaParamType 剥注解/final,取最后一个顶层空白前的类型串(含数组与泛型)。
func javaParamType(parameter string) string {
	param := strings.TrimSpace(parameter)
	for {
		param = strings.TrimSpace(param)
		if strings.HasPrefix(param, "@") {
			i := 1
			for i < len(param) && (isJavaIdentPart(param[i]) || param[i] == '.' || param[i] == '_') {
				i++
			}
			if i < len(param) && param[i] == '(' {
				depth := 1
				i++
				for i < len(param) && depth > 0 {
					if param[i] == '(' {
						depth++
					} else if param[i] == ')' {
						depth--
					}
					i++
				}
			}
			param = param[i:]
			continue
		}
		if strings.HasPrefix(param, "final ") {
			param = strings.TrimSpace(strings.TrimPrefix(param, "final "))
			continue
		}
		break
	}
	depthAngle, depthParen, depthBracket := 0, 0, 0
	for i := len(param) - 1; i >= 0; i-- {
		c := param[i]
		switch c {
		case '>':
			depthAngle++
		case '<':
			if depthAngle > 0 {
				depthAngle--
			}
		case ')':
			depthParen++
		case '(':
			if depthParen > 0 {
				depthParen--
			}
		case ']':
			depthBracket++
		case '[':
			if depthBracket > 0 {
				depthBracket--
			}
		default:
			if (c == ' ' || c == '\t' || c == '\n') &&
				depthAngle == 0 && depthParen == 0 && depthBracket == 0 {
				return strings.TrimSpace(param[:i])
			}
		}
	}
	return param
}

func isJavaSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

func isJavaIdentPart(c byte) bool {
	return c == '_' || c == '$' || (c >= '0' && c <= '9') ||
		(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// matchBrace 从 open('{') 起配对闭括号(掩码文本上字符串/注释已失效,安全)。
func matchBrace(masked string, open int) int {
	depth := 0
	for i := open; i < len(masked); i++ {
		switch masked[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}
