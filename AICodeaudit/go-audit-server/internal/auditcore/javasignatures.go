package auditcore

import "strings"

// JVM 方法签名工具:调用链 logicalId(含返回类型描述符)与 Java 源码解析结果对齐。
// 对应 Java CallChainSignatureUtils / CallChainSignatureNormalizer(纯字符串逻辑,逐条移植)。

// NormalizeSignature 将链上签名规范为常用形式(构造函数空方法名 → <init>)。
func NormalizeSignature(logicalSignature string) string {
	if logicalSignature == "" {
		return logicalSignature
	}
	paren := strings.IndexByte(logicalSignature, '(')
	if paren < 0 {
		return logicalSignature
	}
	lastDot := strings.LastIndex(logicalSignature[:paren], ".")
	if lastDot < 0 {
		return logicalSignature
	}
	if logicalSignature[lastDot+1:paren] != "" {
		return logicalSignature
	}
	return logicalSignature[:lastDot] + ".<init>" + logicalSignature[paren:]
}

// ExtractMethodFromSignature 取签名中的方法名(与 Java extractMethodFromSignature 一致)。
func ExtractMethodFromSignature(sig string) string {
	lastDot := strings.LastIndexByte(sig, '.')
	paren := strings.IndexByte(sig, '(')
	if lastDot >= 0 && paren > lastDot {
		return sig[lastDot+1 : paren]
	}
	return sig
}

// EffectiveMethodName 签名的有效方法名(先规范再提取)。
func EffectiveMethodName(logicalSignature string) string {
	if logicalSignature == "" {
		return ""
	}
	if name := ExtractMethodFromSignature(NormalizeSignature(logicalSignature)); name != "" {
		return name
	}
	return ExtractMethodFromSignature(logicalSignature)
}

// StripReturnDescriptor 去掉链上签名末尾的 JVM 返回类型描述符。
func StripReturnDescriptor(logicalSignature string) string {
	if logicalSignature == "" {
		return logicalSignature
	}
	open := strings.IndexByte(logicalSignature, '(')
	if open < 0 {
		return logicalSignature
	}
	close := findMatchingCloseParen(logicalSignature, open)
	if close < 0 || close >= len(logicalSignature)-1 {
		return logicalSignature
	}
	tail := logicalSignature[close+1:]
	if isJvmReturnDescriptor(tail) {
		return logicalSignature[:close+1]
	}
	return logicalSignature
}

// AllLookupKeys 扩展 lookup:原签名、规范化、去返回类型、构造函数别名、装箱→原始类型展开
// (AI 有时将 boolean 写成 Ljava/lang/Boolean;),全部去重保序。
func AllLookupKeys(chainSignature string) []string {
	keys := newOrderedSet()
	if chainSignature == "" {
		return keys.items
	}
	keys.add(chainSignature)
	normalized := NormalizeSignature(chainSignature)
	keys.add(normalized)
	keys.add(StripReturnDescriptor(chainSignature))
	keys.add(StripReturnDescriptor(normalized))
	addConstructorAliasKeys(keys, chainSignature)
	addConstructorAliasKeys(keys, normalized)
	unboxed := unboxJniDescriptors(chainSignature)
	if unboxed != chainSignature {
		keys.add(unboxed)
		keys.add(StripReturnDescriptor(unboxed))
		addConstructorAliasKeys(keys, unboxed)
	}
	return keys.items
}

// unboxJniDescriptors 将装箱原始类型的 JNI 描述符替换为原始形态(如 Ljava/lang/Boolean; → Z)。
func unboxJniDescriptors(sig string) string {
	if !strings.Contains(sig, "Ljava/lang/") {
		return sig
	}
	open := strings.IndexByte(sig, '(')
	closeIdx := strings.LastIndexByte(sig, ')')
	if open < 0 || closeIdx <= open {
		return sig
	}
	params := sig[open+1 : closeIdx]
	unboxedParams := replaceBoxedJni(params)
	returnPart := sig[closeIdx+1:]
	unboxedReturn := replaceBoxedJni(returnPart)
	if unboxedParams == params && unboxedReturn == returnPart {
		return sig
	}
	return sig[:open+1] + unboxedParams + ")" + unboxedReturn
}

func replaceBoxedJni(s string) string {
	replacer := strings.NewReplacer(
		"Ljava/lang/Boolean;", "Z",
		"Ljava/lang/Byte;", "B",
		"Ljava/lang/Character;", "C",
		"Ljava/lang/Short;", "S",
		"Ljava/lang/Integer;", "I",
		"Ljava/lang/Long;", "J",
		"Ljava/lang/Float;", "F",
		"Ljava/lang/Double;", "D",
	)
	return replacer.Replace(s)
}

// addConstructorAliasKeys 构造函数空方法名 / <init> 形态互转别名。
func addConstructorAliasKeys(keys *orderedSet, logicalSignature string) {
	paren := strings.IndexByte(logicalSignature, '(')
	if paren <= 0 {
		return
	}
	lastDot := strings.LastIndex(logicalSignature[:paren], ".")
	if lastDot < 0 {
		return
	}
	methodPart := logicalSignature[lastDot+1 : paren]
	switch methodPart {
	case "":
		keys.add(logicalSignature)
	case "<init>":
		classFqn := logicalSignature[:lastDot]
		simple := classFqn
		if idx := lastIndexAnyByte(classFqn, "$."); idx >= 0 {
			simple = classFqn[idx+1:]
		}
		if simple != "" {
			keys.add(classFqn + "." + simple + logicalSignature[paren:])
		}
	}
}

// ToDollarInnerSignature FQN 点式内部类(Outer.Inner.method)改写为 Outer$Inner.method;
// 仅当候选内部类段以大写字母开头(Java 类命名约定),与 Java toDollarInnerSignature 一致。
func ToDollarInnerSignature(logicalSignature string) string {
	if logicalSignature == "" {
		return ""
	}
	paren := strings.IndexByte(logicalSignature, '(')
	boundary := len(logicalSignature)
	if paren >= 0 {
		boundary = paren
	}
	// 需要边界前至少两个点:package.Outer.Inner.method
	// (与 Java lastIndexOf('.', boundary-1) 一致:搜索范围含 boundary-1 本身)
	lastDot := strings.LastIndexByte(logicalSignature[:boundary], '.')
	if lastDot <= 0 {
		return ""
	}
	penultimateDot := strings.LastIndexByte(logicalSignature[:lastDot], '.')
	if penultimateDot < 0 {
		return ""
	}
	candidateInner := logicalSignature[penultimateDot+1 : lastDot]
	if candidateInner == "" || candidateInner[0] < 'A' || candidateInner[0] > 'Z' {
		return ""
	}
	return logicalSignature[:penultimateDot] + "$" + logicalSignature[penultimateDot+1:]
}

// GenerateFullJvmKey 生成与调用图 logicalId 一致的完整 JVM 键:Class.method(params)return。
func GenerateFullJvmKey(className, methodName string, paramTypes []string, returnType string) string {
	var jniParams strings.Builder
	for _, paramType := range paramTypes {
		jniParams.WriteString(convertTypeToJni(resolveJavaType(paramType)))
	}
	ret := ""
	if returnType != "" {
		ret = convertTypeToJni(resolveJavaType(returnType))
	}
	return className + "." + methodName + "(" + jniParams.String() + ")" + ret
}

// IndexKeysForMethod 从源码解析出的方法生成全部索引别名(含/不含返回类型);
// packageName 非空时对简单类型名做同包 FQN 补全(覆盖同包类无 import 场景)。
func IndexKeysForMethod(className string, method JavaMethodInfo, packageName string) []string {
	keys := newOrderedSet()
	if method.Name == "" || className == "" {
		return keys.items
	}
	paramTypes := method.ParamTypes
	returnType := method.ReturnType

	full := GenerateFullJvmKey(className, method.Name, paramTypes, returnType)
	keys.add(full)
	if withoutReturn := StripReturnDescriptor(full); withoutReturn != "" {
		keys.add(withoutReturn)
	}

	if packageName != "" {
		hasSimpleName := false
		for _, p := range paramTypes {
			if !strings.Contains(p, ".") && !isJavaPrimitive(p) {
				hasSimpleName = true
				break
			}
		}
		if !hasSimpleName && returnType != "" && !strings.Contains(returnType, ".") &&
			!isJavaPrimitive(returnType) && returnType != "void" {
			hasSimpleName = true
		}
		if hasSimpleName {
			resolvedParams := make([]string, len(paramTypes))
			for i, p := range paramTypes {
				resolvedParams[i] = qualifyWithPackage(p, packageName)
			}
			resolvedReturn := qualifyWithPackage(returnType, packageName)
			fullQualified := GenerateFullJvmKey(className, method.Name, resolvedParams, resolvedReturn)
			keys.add(fullQualified)
			if withoutReturnQ := StripReturnDescriptor(fullQualified); withoutReturnQ != "" {
				keys.add(withoutReturnQ)
			}
		}
	}
	return keys.items
}

// registerConstructorAliasKeys <init> 方法追加「空方法名 / 类简单名(取最后一个 '.' 之后,
// 与 Java ProjectArchiveSession.registerConstructorAliases 一致)」两种形态别名。
func registerConstructorAliasKeys(blocks map[string]string, classFqn, methodName, jniSignature, methodBlock string) {
	if methodName != "<init>" {
		return
	}
	paren := strings.IndexByte(jniSignature, '(')
	if paren <= 0 {
		return
	}
	params := jniSignature[paren:]
	if _, exists := blocks[classFqn+"."+params]; !exists {
		blocks[classFqn+"."+params] = methodBlock
	}
	simple := classFqn[strings.LastIndexByte(classFqn, '.')+1:]
	if simple != "" {
		if _, exists := blocks[classFqn+"."+simple+params]; !exists {
			blocks[classFqn+"."+simple+params] = methodBlock
		}
	}
}

// qualifyWithPackage 对简单类型名(无 '.'、非基本类型、非 void)前缀 packageName。
func qualifyWithPackage(typeName, packageName string) string {
	if typeName == "" || packageName == "" {
		return typeName
	}
	base := strings.TrimSpace(typeName)
	// 泛型擦除
	suffix := ""
	if lt := strings.IndexByte(base, '<'); lt >= 0 {
		suffix = base[lt:]
		base = strings.TrimSpace(base[:lt])
	}
	// 数组维度
	arrSuffix := ""
	for strings.HasSuffix(base, "[]") {
		arrSuffix += "[]"
		base = strings.TrimSpace(base[:len(base)-2])
	}
	if strings.Contains(base, ".") || isJavaPrimitive(base) || base == "void" {
		return typeName
	}
	return packageName + "." + base + arrSuffix + suffix
}

func isJavaPrimitive(typeName string) bool {
	switch typeName {
	case "void", "boolean", "byte", "char", "short", "int", "long", "float", "double":
		return true
	default:
		return false
	}
}

func isJvmReturnDescriptor(tail string) bool {
	if tail == "" {
		return false
	}
	c := tail[0]
	return c == 'L' || c == '[' || strings.IndexByte("VZBCSIJFD", c) >= 0
}

func findMatchingCloseParen(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// convertTypeToJni Java 源码类型 → JNI 描述符(泛型擦除、数组维度前置)。
func convertTypeToJni(typeName string) string {
	if typeName == "" {
		return "V"
	}
	t := strings.TrimSpace(typeName)
	arr := 0
	for strings.HasSuffix(t, "[]") {
		arr++
		t = strings.TrimSpace(t[:len(t)-2])
	}
	if lt := strings.IndexByte(t, '<'); lt >= 0 {
		t = strings.TrimSpace(t[:lt])
	}
	var base string
	switch t {
	case "void":
		base = "V"
	case "boolean":
		base = "Z"
	case "byte":
		base = "B"
	case "char":
		base = "C"
	case "short":
		base = "S"
	case "int":
		base = "I"
	case "long":
		base = "J"
	case "float":
		base = "F"
	case "double":
		base = "D"
	default:
		base = "L" + strings.ReplaceAll(t, ".", "/") + ";"
	}
	return strings.Repeat("[", arr) + base
}

// resolveJavaType 常见简单类型名 → FQN(与调用图生成器常见约定一致)。
func resolveJavaType(typeName string) string {
	if typeName == "" {
		return typeName
	}
	t := strings.TrimSpace(typeName)
	if lt := strings.IndexByte(t, '<'); lt >= 0 {
		t = strings.TrimSpace(t[:lt])
	}
	for strings.HasSuffix(t, "[]") {
		t = strings.TrimSpace(t[:len(t)-2])
	}
	if strings.Contains(t, ".") {
		return strings.TrimSpace(typeName)
	}
	wellKnown := map[string]string{
		"String":              "java.lang.String",
		"Integer":             "java.lang.Integer",
		"Long":                "java.lang.Long",
		"Boolean":             "java.lang.Boolean",
		"Object":              "java.lang.Object",
		"List":                "java.util.List",
		"ArrayList":           "java.util.ArrayList",
		"LinkedList":          "java.util.LinkedList",
		"Set":                 "java.util.Set",
		"HashSet":             "java.util.HashSet",
		"LinkedHashSet":       "java.util.LinkedHashSet",
		"Map":                 "java.util.Map",
		"HashMap":             "java.util.HashMap",
		"LinkedHashMap":       "java.util.LinkedHashMap",
		"Collection":          "java.util.Collection",
		"Optional":            "java.util.Optional",
		"MultipartFile":       "org.springframework.web.multipart.MultipartFile",
		"HttpServletRequest":  "javax.servlet.http.HttpServletRequest",
		"HttpServletResponse": "javax.servlet.http.HttpServletResponse",
	}
	if fqn, ok := wellKnown[t]; ok {
		return fqn
	}
	return strings.TrimSpace(typeName)
}

func lastIndexAnyByte(s, chars string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if strings.IndexByte(chars, s[i]) >= 0 {
			return i
		}
	}
	return -1
}

// orderedSet 去重保序集合(对齐 Java LinkedHashSet)。
type orderedSet struct {
	items []string
	seen  map[string]struct{}
}

func newOrderedSet() *orderedSet {
	return &orderedSet{seen: map[string]struct{}{}}
}

func (s *orderedSet) add(value string) {
	if value == "" {
		return
	}
	if _, exists := s.seen[value]; !exists {
		s.seen[value] = struct{}{}
		s.items = append(s.items, value)
	}
}
