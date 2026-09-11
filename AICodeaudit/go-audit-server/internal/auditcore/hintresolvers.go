package auditcore

import (
	"regexp"
	"strconv"
	"strings"
)

// hint 解析语言 SPI(对应 Java MethodHintResolver/MethodHintResolvers)。
// 注册序:Go → PHP → Java 兜底(hint 前缀或语言码优先匹配)。
// 匹配矩阵与拒猜纪律见 docs/multi-language-dify-audit-dsl-design.md §6.2。

type methodHintResolver interface {
	supports(language, hint string) bool
	resolveFrame(methodHint string, scope []*CallChainFrame) *CallChainFrame
	fallbackCandidates(hint string, chainClassFqns []string) []string
}

var hintResolvers = []methodHintResolver{
	goMethodHintResolver{},
	phpMethodHintResolver{},
	javaMethodHintResolver{},
}

// ResolveFrameByHint 按 hint 解析链上帧(禁止默认回落到最后一帧)。
func ResolveFrameByHint(language, methodHint string, scope []*CallChainFrame) *CallChainFrame {
	if strings.TrimSpace(methodHint) == "" {
		return nil
	}
	hint := strings.TrimSpace(methodHint)
	return selectResolver(language, hint).resolveFrame(hint, scope)
}

// FallbackCandidates 归档回退候选;从 ctx 收集链上顶层类 FQN 后按语言分流。
func FallbackCandidates(hint string, ctx *AuditContext) []string {
	if strings.TrimSpace(hint) == "" {
		return nil
	}
	language := ""
	if ctx != nil {
		language = ctx.Language
	}
	return selectResolver(language, strings.TrimSpace(hint)).
		fallbackCandidates(strings.TrimSpace(hint), collectChainClassFqns(ctx))
}

func selectResolver(language, hint string) methodHintResolver {
	for _, resolver := range hintResolvers {
		if resolver.supports(language, hint) {
			return resolver
		}
	}
	return javaMethodHintResolver{}
}

func collectChainClassFqns(ctx *AuditContext) []string {
	seen := map[string]bool{}
	var out []string
	if ctx == nil {
		return out
	}
	var allFrames []*CallChainFrame
	allFrames = append(allFrames, ctx.ChainFrames...)
	allFrames = append(allFrames, ctx.RelatedFrames...)
	for _, frame := range allFrames {
		if frame == nil || frame.LogicalSignature == "" {
			continue
		}
		fqn := ClassFqnFromSignature(frame.LogicalSignature)
		if fqn == "" {
			continue
		}
		if dollar := strings.IndexByte(fqn, '$'); dollar > 0 {
			fqn = fqn[:dollar]
		}
		if !seen[fqn] {
			seen[fqn] = true
			out = append(out, fqn)
		}
	}
	return out
}

// ClassFqnFromSignature 与 Java ProjectArchiveSession.classFqnFromSignature 对等。
func ClassFqnFromSignature(sig string) string {
	if !strings.Contains(sig, ".") {
		return ""
	}
	lastDot := strings.LastIndexByte(sig, '.')
	paren := strings.IndexByte(sig, '(')
	if paren > lastDot {
		return sig[:lastDot]
	}
	return ""
}

// ---------------------------------------------------------------- Go 解析器

var (
	goLineSuffix    = regexp.MustCompile(`@L(\d+)$`)
	goPointerMethod = regexp.MustCompile(`^\(\*([A-Za-z0-9_]+)\)\.([A-Za-z0-9_]+)$`)
)

type goMethodHintResolver struct{}

// IsGoHint 完整 go: 逻辑串形态。
func IsGoHint(hint string) bool { return strings.HasPrefix(strings.TrimSpace(hint), "go:") }

func (goMethodHintResolver) supports(language, hint string) bool {
	return IsGoHint(hint) || language == LangGo
}

func (goMethodHintResolver) resolveFrame(methodHint string, scope []*CallChainFrame) *CallChainFrame {
	return resolveGoFrame(methodHint, scope)
}

func (goMethodHintResolver) fallbackCandidates(hint string, _ []string) []string {
	return goFallbackCandidates(hint)
}

// goMethodRef 解析后的 Go 方法标识(帧签名与 hint 共用)。
type goMethodRef struct {
	pkg      string
	receiver string
	method   string
	// base 剥行号后的原文(exact 匹配用)。
	base string
	line *int
}

func resolveGoFrame(methodHint string, scope []*CallChainFrame) *CallChainFrame {
	hint := parseGoMethod(methodHint)
	if hint == nil || len(scope) == 0 {
		return nil
	}
	var exact, pkgRecvMethod, recvMethod, methodOnly []*CallChainFrame
	for _, frame := range scope {
		if frame == nil || !IsGoSignature(frame.LogicalSignature) {
			continue
		}
		ref := parseGoMethod(frame.LogicalSignature)
		if ref == nil {
			continue
		}
		if hint.base == ref.base {
			exact = append(exact, frame)
			continue
		}
		if hint.method != ref.method {
			continue
		}
		switch {
		case hint.pkg != "" && pkgCompatible(hint.pkg, ref.pkg) &&
			((hint.receiver != "" && receiverEquals(hint.receiver, ref.receiver)) ||
				(hint.receiver == "" && ref.receiver == "")):
			pkgRecvMethod = append(pkgRecvMethod, frame)
		case hint.receiver != "" && receiverEquals(hint.receiver, ref.receiver) &&
			(hint.pkg == "" || !pkgCompatible(hint.pkg, ref.pkg) || ref.receiver != ""):
			recvMethod = append(recvMethod, frame)
		case hint.receiver == "" && hint.pkg == "":
			methodOnly = append(methodOnly, frame)
		}
	}
	// 同签名重复帧取最后一个(对齐 Java exact 分支行为)
	if len(exact) > 0 {
		return exact[len(exact)-1]
	}
	if resolved := uniqueOrDisambiguateByLine(pkgRecvMethod, hint.line); resolved != nil {
		return resolved
	}
	if resolved := uniqueOrDisambiguateByLine(recvMethod, hint.line); resolved != nil {
		return resolved
	}
	return uniqueOrDisambiguateByLine(methodOnly, hint.line)
}

// GoFallbackCandidates Go hint 的归档回退候选变体:原始串、剥 @L 行号、剥 func(...) 段、
// 剥 go: 前缀、指针接收者归一((*T).M → T.M)。Go 不做大小写变体(标识符大小写敏感)。
func goFallbackCandidates(hint string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(candidate string) {
		trimmed := strings.TrimSpace(candidate)
		if trimmed != "" && !seen[trimmed] {
			seen[trimmed] = true
			out = append(out, trimmed)
		}
	}
	s := strings.TrimSpace(hint)
	if s == "" {
		return out
	}
	add(s)

	noLine := s
	if loc := goLineSuffix.FindStringSubmatchIndex(s); loc != nil {
		noLine = strings.TrimSpace(s[:loc[0]])
		add(noLine)
	}
	noFunc := stripGoFuncPart(noLine)
	add(noFunc)

	if strings.HasPrefix(noLine, "go:") {
		add(noLine[3:])
	}
	if strings.HasPrefix(noFunc, "go:") {
		add(noFunc[3:])
	}
	if ref := parseGoMethod(s); ref != nil && ref.pkg != "" && ref.receiver != "" && ref.method != "" {
		normalized := normalizeGoReceiver(ref.receiver)
		if normalized != ref.receiver {
			add("go:" + ref.pkg + "#" + normalized + "." + ref.method)
		}
	}
	return out
}

// parseGoMethod 解析 Go 逻辑签名或退化格式 hint;返回 nil 表示形态不完整。
func parseGoMethod(raw string) *goMethodRef {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	var line *int
	if loc := goLineSuffix.FindStringSubmatchIndex(s); loc != nil {
		if v, err := strconv.Atoi(s[loc[2]:loc[3]]); err == nil {
			line = &v
		}
		s = strings.TrimSpace(s[:loc[0]])
	}
	if s == "" {
		return nil
	}
	base := s
	var pkg, receiver, method string
	if strings.HasPrefix(s, "go:") {
		hash := strings.IndexByte(s, '#')
		if hash < 0 {
			return nil
		}
		pkg = s[3:hash]
		rest := s[hash+1:]
		ident := rest
		if funcIdx := strings.Index(rest, " func("); funcIdx >= 0 {
			ident = rest[:funcIdx]
		}
		if dot := strings.LastIndexByte(ident, '.'); dot >= 0 {
			receiver = ident[:dot]
			method = ident[dot+1:]
		} else {
			method = ident
		}
	} else if m := goPointerMethod.FindStringSubmatch(s); m != nil {
		receiver = m[1]
		method = m[2]
	} else {
		// 退化格式:pkg/path.Recv.M、a.b.Recv.M、Recv.M、pkg/func、M。
		// 从右固定切出 method 与 receiver 两段,其余整体作为包前缀;
		// 前缀含 '/' 时视为包路径(接收者类型名不含 '/')。
		identPart := s
		if paren := strings.IndexByte(s, '('); paren >= 0 {
			identPart = s[:paren]
		}
		if identPart == "" || strings.HasPrefix(identPart, ".") || strings.HasSuffix(identPart, ".") {
			return nil
		}
		dot1 := strings.LastIndexByte(identPart, '.')
		if dot1 < 0 {
			method = identPart
		} else {
			method = identPart[dot1+1:]
			dot2 := strings.LastIndexByte(identPart[:dot1], '.')
			if dot2 >= 0 {
				receiver = identPart[dot2+1 : dot1]
				pkg = identPart[:dot2]
			} else {
				candidate := identPart[:dot1]
				if strings.Contains(candidate, "/") {
					pkg = candidate
				} else {
					receiver = candidate
				}
			}
		}
	}
	if method == "" {
		return nil
	}
	return &goMethodRef{pkg: pkg, receiver: receiver, method: method, base: base, line: line}
}

func uniqueOrDisambiguateByLine(candidates []*CallChainFrame, hintLine *int) *CallChainFrame {
	if len(candidates) == 0 {
		return nil
	}
	if len(candidates) == 1 {
		return candidates[0]
	}
	if hintLine == nil {
		return nil
	}
	var matched *CallChainFrame
	for _, frame := range candidates {
		if frameLine := parseFrameLine(frame.Line); frameLine != nil && *frameLine == *hintLine {
			if matched != nil {
				return nil
			}
			matched = frame
		}
	}
	return matched
}

func parseFrameLine(line string) *int {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return nil
	}
	v, err := strconv.Atoi(trimmed)
	if err != nil {
		return nil
	}
	return &v
}

// pkgCompatible hint 的包路径可能是完整包或末尾若干段;按段边界对齐帧的完整包路径。
func pkgCompatible(hintPkg, framePkg string) bool {
	if framePkg == "" || hintPkg == "" {
		return false
	}
	return framePkg == hintPkg ||
		strings.HasSuffix(framePkg, "."+hintPkg) ||
		strings.HasSuffix(framePkg, "/"+hintPkg)
}

func receiverEquals(left, right string) bool {
	if left == "" || right == "" {
		return false
	}
	return normalizeGoReceiver(left) == normalizeGoReceiver(right)
}

// normalizeGoReceiver (*T) 与 T 统一。
func normalizeGoReceiver(receiver string) string {
	receiver = strings.ReplaceAll(receiver, "(*", "")
	receiver = strings.ReplaceAll(receiver, ")", "")
	return strings.TrimSpace(receiver)
}

func stripGoFuncPart(s string) string {
	if funcIdx := strings.Index(s, " func("); funcIdx >= 0 {
		return strings.TrimSpace(s[:funcIdx])
	}
	return s
}

// ---------------------------------------------------------------- PHP 解析器

const phpExt = ".php"

type phpMethodHintResolver struct{}

// IsPhpHint 完整 php: 逻辑串,或含 :: 的类::方法退化格式。
func IsPhpHint(hint string) bool {
	trimmed := strings.TrimSpace(hint)
	return strings.HasPrefix(trimmed, PHPSignaturePrefix) || strings.Contains(trimmed, "::")
}

func (phpMethodHintResolver) supports(language, hint string) bool {
	return IsPhpHint(hint) || language == LangPHP
}

func (phpMethodHintResolver) resolveFrame(methodHint string, scope []*CallChainFrame) *CallChainFrame {
	return resolvePhpFrame(methodHint, scope)
}

func (phpMethodHintResolver) fallbackCandidates(hint string, _ []string) []string {
	return phpFallbackCandidates(hint)
}

// phpMethodRef 解析后的 PHP 方法/函数标识(帧签名与 hint 共用)。
type phpMethodRef struct {
	// file 相对文件路径(php: 逻辑串/文件退化格式才有)。
	file string
	// clazz 文件基名推导的类名(PSR-4)或退化格式的末段类名。
	clazz string
	// method 方法名或文件级函数名。
	method string
	// base 剥行号语义前的原文(exact 匹配用,保留原始大小写)。
	base string
	line *int
}

func resolvePhpFrame(methodHint string, scope []*CallChainFrame) *CallChainFrame {
	hint := parsePhpMethod(methodHint)
	if hint == nil || len(scope) == 0 {
		return nil
	}
	var exact, fileMethod, classMethod, methodOnly []*CallChainFrame
	for _, frame := range scope {
		if frame == nil {
			continue
		}
		ref := phpFrameRef(frame)
		if ref == nil {
			continue
		}
		if hint.base == ref.base {
			exact = append(exact, frame)
			continue
		}
		if !identifierEquals(hint.method, ref.method) {
			continue
		}
		switch {
		case hint.file != "" && phpFileCompatible(hint.file, ref.file):
			fileMethod = append(fileMethod, frame)
		case hint.clazz != "" && identifierEquals(hint.clazz, ref.clazz):
			classMethod = append(classMethod, frame)
		case hint.file == "" && hint.clazz == "":
			methodOnly = append(methodOnly, frame)
		}
	}
	// 同签名重复帧取最后一个(对齐 Go/Java exact 分支行为)
	if len(exact) > 0 {
		return exact[len(exact)-1]
	}
	if resolved := uniqueOrDisambiguateByLine(fileMethod, hint.line); resolved != nil {
		return resolved
	}
	if resolved := uniqueOrDisambiguateByLine(classMethod, hint.line); resolved != nil {
		return resolved
	}
	return uniqueOrDisambiguateByLine(methodOnly, hint.line)
}

func phpFallbackCandidates(hint string) []string {
	var out []string
	s := strings.TrimSpace(hint)
	if s == "" {
		return out
	}
	addCandidate := func(candidate string) {
		if strings.TrimSpace(candidate) != "" {
			for _, existing := range out {
				if existing == candidate {
					return
				}
			}
			out = append(out, candidate)
		}
	}
	addCandidate(s)
	noPrefix := ""
	if strings.HasPrefix(s, PHPSignaturePrefix) {
		noPrefix = s[len(PHPSignaturePrefix):]
	}
	noLine := stripPhpLineSegment(s)
	bare := ""
	if noPrefix != "" {
		bare = stripPhpLineSegment(noPrefix)
	}
	addCandidate(noPrefix)
	addCandidate(noLine)
	addCandidate(bare)
	return out
}

// phpFrameRef 解析帧侧 PHP 引用:优先 php: 逻辑签名;php 上下文中无前缀帧退化为 方法名+文件/类名。
func phpFrameRef(frame *CallChainFrame) *phpMethodRef {
	if strings.HasPrefix(frame.LogicalSignature, PHPSignaturePrefix) {
		return parsePhpMethod(frame.LogicalSignature)
	}
	if frame.MethodName == "" {
		return nil
	}
	file := frame.File
	if file == "" {
		file = frame.ClassName
	}
	return &phpMethodRef{file: file, clazz: phpClassFromFile(file), method: frame.MethodName}
}

// parsePhpMethod 解析 PHP 逻辑签名(php:file#method[#line])或退化格式 hint。
func parsePhpMethod(raw string) *phpMethodRef {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	var line *int
	base := s
	if strings.HasPrefix(s, PHPSignaturePrefix) {
		parts := strings.Split(s[len(PHPSignaturePrefix):], "#")
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return nil
		}
		if len(parts) >= 3 {
			line = phpParseLine(parts[2])
		}
		return &phpMethodRef{file: parts[0], clazz: phpClassFromFile(parts[0]), method: parts[1], base: base, line: line}
	}
	// 退化格式: ns\Class::method、Class::method、function_name、file.php[#method]。
	if sep := strings.Index(s, "::"); sep >= 0 {
		classPart := s[:sep]
		methodPart := stripPhpLineSegment(s[sep+2:])
		if classPart == "" || methodPart == "" {
			return nil
		}
		clazz := classPart
		if idx := strings.LastIndex(classPart, "\\"); idx >= 0 {
			clazz = classPart[idx+1:]
		}
		return &phpMethodRef{clazz: clazz, method: methodPart, base: base}
	}
	// file.php#method[#line]:带扩展名的文件路径形态
	if strings.HasSuffix(strings.ToLower(s), phpExt) && strings.Contains(s, "#") {
		parts := strings.Split(s, "#")
		if len(parts) >= 2 && parts[1] != "" {
			ref := &phpMethodRef{file: parts[0], clazz: phpClassFromFile(parts[0]), method: parts[1], base: base}
			if len(parts) >= 3 {
				ref.line = phpParseLine(parts[2])
			}
			return ref
		}
	}
	// 纯文件路径:无方法段,不参与帧解析(归档回退负责整文件回传)
	if strings.HasSuffix(strings.ToLower(s), phpExt) {
		return nil
	}
	// 文件级函数名或裸方法名
	if strings.Contains(s, " ") || strings.Contains(s, "(") {
		return nil
	}
	return &phpMethodRef{method: s, base: base}
}

// identifierEquals PHP 类名/方法名/函数名不区分大小写;文件路径区分大小写。
func identifierEquals(left, right string) bool {
	return left != "" && right != "" && strings.EqualFold(left, right)
}

// phpFileCompatible hint 的文件路径可能是完整路径或尾部若干段;按段边界尾部对齐帧的完整路径。
func phpFileCompatible(hintFile, frameFile string) bool {
	if frameFile == "" {
		return false
	}
	return frameFile == hintFile || strings.HasSuffix(frameFile, "/"+hintFile)
}

// phpClassFromFile 从文件路径推导类名:UserController.php → UserController(PSR-4 约定)。
func phpClassFromFile(file string) string {
	if file == "" {
		return ""
	}
	name := file
	if slash := strings.LastIndexAny(name, "/\\"); slash >= 0 {
		name = name[slash+1:]
	}
	if lower := strings.ToLower(name); strings.HasSuffix(lower, phpExt) {
		name = name[:len(name)-len(phpExt)]
	}
	return name
}

func stripPhpLineSegment(s string) string {
	hash := strings.LastIndexByte(s, '#')
	if hash < 0 {
		return s
	}
	if isNumeric(s[hash+1:]) {
		return s[:hash]
	}
	return s
}

func phpParseLine(raw string) *int {
	if !isNumeric(raw) {
		return nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return nil
	}
	return &v
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- Java 解析器

type javaMethodHintResolver struct{}

func (javaMethodHintResolver) supports(language, hint string) bool {
	// Java 为默认承接者:非 Go/PHP hint、非 Go/PHP 上下文均走此实现(含未知语言降级)。
	if IsGoHint(hint) || IsPhpHint(hint) {
		return false
	}
	return language != LangGo && language != LangPHP
}

func (javaMethodHintResolver) resolveFrame(methodHint string, scope []*CallChainFrame) *CallChainFrame {
	if strings.TrimSpace(methodHint) == "" || len(scope) == 0 {
		return nil
	}
	hint := strings.TrimSpace(methodHint)
	requestedClassName := javaClassNameFromHint(hint)
	requestedMethodName := javaMethodNameFromHint(hint)

	var exact, classMethod, nestedClassMethod, simpleClassMatch, methodOnly []*CallChainFrame
	for _, frame := range scope {
		if hint == frame.LogicalSignature || hint == frame.NormalizedSignature {
			exact = append(exact, frame)
		}
		if frame.ClassName != "" && frame.MethodName != "" {
			cm := frame.ClassName + "." + frame.MethodName
			if hint == cm || strings.HasSuffix(hint, "."+frame.MethodName) {
				if hint == cm || strings.Contains(hint, frame.ClassName) {
					classMethod = append(classMethod, frame)
				}
			}
		}
		if requestedClassName != "" && requestedMethodName != "" &&
			requestedMethodName == frame.MethodName && javaIsSameOrEnclosingClass(requestedClassName, frame) {
			nestedClassMethod = append(nestedClassMethod, frame)
		}
		if requestedClassName != "" && !strings.Contains(requestedClassName, ".") &&
			requestedMethodName == frame.MethodName && javaSimpleClassMatches(requestedClassName, frame) {
			simpleClassMatch = append(simpleClassMatch, frame)
		}
		if frame.MethodName == hint {
			methodOnly = append(methodOnly, frame)
		}
	}
	switch {
	case len(exact) == 1:
		return exact[0]
	case len(exact) > 1:
		return exact[len(exact)-1]
	case len(classMethod) == 1:
		return classMethod[0]
	case len(nestedClassMethod) == 1:
		return nestedClassMethod[0]
	case len(simpleClassMatch) == 1:
		return simpleClassMatch[0]
	case len(methodOnly) == 1:
		return methodOnly[0]
	default:
		return nil
	}
}

// javaFallbackCandidates 与 Java buildFallbackSignatureCandidates 同序(含内部类 $ 变体)。
func (javaMethodHintResolver) fallbackCandidates(hint string, chainClassFqns []string) []string {
	var candidates []string
	if strings.TrimSpace(hint) == "" {
		return candidates
	}
	candidates = append(candidates, hint)

	hintNoParams := hint
	params := ""
	if idx := strings.IndexByte(hint, '('); idx >= 0 {
		hintNoParams = hint[:idx]
		params = hint[idx:]
	}
	parts := strings.Split(hintNoParams, ".")
	if len(parts) < 2 {
		return candidates
	}
	methodName := parts[len(parts)-1]
	innerClassName := parts[len(parts)-2]

	if innerClassName != "" && !strings.Contains(innerClassName, ".") {
		for _, outerFqn := range chainClassFqns {
			if outerFqn == "" {
				continue
			}
			simpleName := outerFqn
			if idx := strings.LastIndexByte(outerFqn, '.'); idx >= 0 {
				simpleName = outerFqn[idx+1:]
			}
			if simpleName == innerClassName || simpleName == innerClassName+"Impl" {
				fqVariant := outerFqn + "." + methodName + params
				if !containsString(candidates, fqVariant) {
					candidates = append(candidates, fqVariant)
				}
			}
		}
		for _, outerFqn := range chainClassFqns {
			if outerFqn == "" {
				continue
			}
			innerVariant := outerFqn + "$" + innerClassName + "." + methodName + params
			if !containsString(candidates, innerVariant) {
				candidates = append(candidates, innerVariant)
			}
			if len(parts) >= 3 {
				nestedInner := outerFqn
				for i := len(parts) - 2; i >= 1; i-- {
					nestedInner = nestedInner + "$" + parts[i]
				}
				deepVariant := nestedInner + "." + methodName + params
				if !containsString(candidates, deepVariant) {
					candidates = append(candidates, deepVariant)
				}
			}
		}
	}
	return candidates
}

func javaIsSameOrEnclosingClass(requestedClassName string, frame *CallChainFrame) bool {
	if frame == nil {
		return false
	}
	return javaIsSameOrEnclosingClassName(requestedClassName, frame.ClassName) ||
		javaIsSameOrEnclosingClassName(requestedClassName, ClassFqnFromSignature(frame.LogicalSignature))
}

func javaIsSameOrEnclosingClassName(requestedClassName, frameClassName string) bool {
	if requestedClassName == "" || frameClassName == "" {
		return false
	}
	return requestedClassName == frameClassName ||
		strings.HasPrefix(requestedClassName, frameClassName+"$") ||
		strings.HasPrefix(frameClassName, requestedClassName+"$")
}

func javaSimpleClassMatches(requestedClassName string, frame *CallChainFrame) bool {
	if frame == nil {
		return false
	}
	if javaSimpleNameOf(frame.ClassName) == requestedClassName {
		return true
	}
	fromSig := ClassFqnFromSignature(frame.LogicalSignature)
	return fromSig != "" && javaSimpleNameOf(fromSig) == requestedClassName
}

func javaSimpleNameOf(fqn string) string {
	base := fqn
	if dollar := strings.IndexByte(base, '$'); dollar > 0 {
		base = base[:dollar]
	}
	if idx := strings.LastIndexByte(base, '.'); idx >= 0 {
		return base[idx+1:]
	}
	return base
}

func javaClassNameFromHint(hint string) string {
	paren := strings.IndexByte(hint, '(')
	boundary := len(hint)
	if paren >= 0 {
		boundary = paren
	}
	lastDot := strings.LastIndexByte(hint[:boundary], '.')
	if lastDot > 0 {
		return hint[:lastDot]
	}
	return ""
}

func javaMethodNameFromHint(hint string) string {
	paren := strings.IndexByte(hint, '(')
	boundary := len(hint)
	if paren >= 0 {
		boundary = paren
	}
	lastDot := strings.LastIndexByte(hint[:boundary], '.')
	if lastDot >= 0 && lastDot+1 < boundary {
		return hint[lastDot+1 : boundary]
	}
	return ""
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}
