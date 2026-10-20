package auditcore

import (
	"archive/zip"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"regexp"
	"strings"
	"sync"
)

// 文本资源读取上限(与 Java MAX_TEXT_RESOURCE_BYTES 一致)。
const maxTextResourceBytes = 512 * 1024

// 包目录回传的总量字符帽(与 Java MAX_GO_PACKAGE_CHARS 一致)。
const maxGoPackageChars = 24000

var errResourceTooLarge = errors.New("archive text resource exceeds size cap")

// TextResource 归档中的文本资源(对应 Java TextResourceResult)。
type TextResource struct {
	EntryPath string
	Content   string
}

// Archive 项目代码包会话(对应 Java ProjectArchiveSession 的补码资源面)。
// 实现必须并发安全;nil Archive 等价于"未打开代码包",各 Load 返回未命中。
type Archive interface {
	IsZipReady() bool
	// LoadXMLResource 按路径读取 XML 资源;找不到返回 nil。
	LoadXMLResource(pathHint string) *TextResource
	// LoadGoSourceResource .go/.tmpl 文件回传全文;包目录回传包内 .go 拼接(总量帽)。
	LoadGoSourceResource(pathHint string) *TextResource
	// LoadClassSource 按类 FQN 回传完整源码(.java);.class 反编译暂不支持(一期接缝)。
	LoadClassSource(classHint string) *TextResource
}

// ZipArchive 基于 zip 代码包的实现。
type ZipArchive struct {
	path string
	file *zip.ReadCloser

	mu sync.Mutex
	// goDeclCache .go 条目 → 函数声明列表(与 Java goDeclCache 对应)。
	goDeclCache map[string][]goFuncDecl
	// javaClassCache / javaFailed 类 FQN → 方法块键索引 / 加载失败负缓存。
	javaClassCache map[string]*javaClassIndex
	javaFailed     map[string]bool
}

// OpenZipArchive 打开代码包 zip;文件不存在或不是合法 zip 时返回错误(调用方以 nil Archive 降级)。
func OpenZipArchive(path string) (*ZipArchive, error) {
	reader, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	return &ZipArchive{
		path:           path,
		file:           reader,
		goDeclCache:    map[string][]goFuncDecl{},
		javaClassCache: map[string]*javaClassIndex{},
		javaFailed:     map[string]bool{},
	}, nil
}

// Close 关闭底层 zip 句柄。
func (z *ZipArchive) Close() error {
	if z == nil || z.file == nil {
		return nil
	}
	return z.file.Close()
}

func (z *ZipArchive) IsZipReady() bool { return z != nil && z.file != nil }

func (z *ZipArchive) LoadXMLResource(pathHint string) *TextResource {
	if !z.IsZipReady() || !LooksLikeXmlResourceHint(pathHint) {
		return nil
	}
	hint := strings.TrimSpace(pathHint)
	entry := z.findZipEntry(hint)
	if entry == nil {
		return nil
	}
	entryName := NormalizeEntryPath(entry.Name)
	if !strings.HasSuffix(strings.ToLower(entryName), ".xml") {
		return nil
	}
	content, err := z.readEntryText(entry)
	if err != nil || strings.TrimSpace(content) == "" {
		return nil
	}
	return &TextResource{EntryPath: entryName, Content: content}
}

func (z *ZipArchive) LoadGoSourceResource(pathHint string) *TextResource {
	if !z.IsZipReady() || !LooksLikeGoSourceHint(pathHint) {
		return nil
	}
	hint := strings.TrimSpace(pathHint)
	lower := strings.ToLower(hint)
	if strings.HasSuffix(lower, ".go") || strings.HasSuffix(lower, ".tmpl") {
		entry := z.findZipEntry(hint)
		if entry == nil {
			return nil
		}
		entryName := NormalizeEntryPath(entry.Name)
		content, err := z.readEntryText(entry)
		if err != nil || strings.TrimSpace(content) == "" {
			return nil
		}
		return &TextResource{EntryPath: entryName, Content: content}
	}
	// 包目录:拼接包内 .go 文件,超限时截断并保留文件清单引导(与 Java 同序同文案)。
	dirPrefix := hint
	if !strings.HasSuffix(dirPrefix, "/") {
		dirPrefix += "/"
	}
	var content, fileList strings.Builder
	truncated := false
	for _, entry := range z.file.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		name := NormalizeEntryPath(entry.Name)
		if !strings.HasPrefix(name, dirPrefix) || !strings.HasSuffix(strings.ToLower(name), ".go") {
			continue
		}
		fileList.WriteString("- ")
		fileList.WriteString(name)
		fileList.WriteByte('\n')
		if truncated {
			continue
		}
		part, err := z.readEntryText(entry)
		if err != nil {
			continue
		}
		if content.Len()+len(part) > maxGoPackageChars {
			if remain := maxGoPackageChars - content.Len(); remain > 0 {
				content.WriteString(part[:remain])
			}
			truncated = true
			continue
		}
		content.WriteString(part)
		content.WriteByte('\n')
	}
	if content.Len() == 0 {
		return nil
	}
	body := content.String()
	if truncated {
		body = body + fmt.Sprintf("\n〔包源码超过 %d 字符已截断;包内文件清单:〕\n", maxGoPackageChars) + fileList.String()
	}
	return &TextResource{EntryPath: dirPrefix, Content: body}
}

// LoadClassSource 按类 FQN 回传 .java 源码。
// 一期接缝:嵌套归档(jar-in-zip)与 .class 反编译不支持,未命中直接返回 nil。
func (z *ZipArchive) LoadClassSource(classHint string) *TextResource {
	if !z.IsZipReady() || !LooksLikeClassFqnHint(classHint) {
		return nil
	}
	classFqn := NormalizeClassFqnHint(classHint)
	classRelPath := strings.ReplaceAll(classFqn, ".", "/")
	for _, candidate := range classSourceCandidates(classRelPath) {
		entry := z.findZipEntry(candidate)
		if entry == nil {
			continue
		}
		content, err := z.readEntryText(entry)
		if err != nil || strings.TrimSpace(content) == "" {
			continue
		}
		entryPath := NormalizeEntryPath(entry.Name)
		if entryPath == "" {
			entryPath = candidate
		}
		return &TextResource{EntryPath: entryPath, Content: content}
	}
	return nil
}

// classSourceCandidates 顶层类 → 外围顶层类(内部类 FQN 去 $ 尾段)的查找次序。
func classSourceCandidates(classRelPath string) []string {
	candidates := []string{classRelPath + ".java"}
	if dollar := strings.LastIndexByte(classRelPath, '$'); dollar > 0 {
		candidates = append(candidates, classRelPath[:dollar]+".java")
	}
	return candidates
}

// findZipEntry 与 Java ArchiveEntryUtils.findZipEntry 同语义:
// 归一化精确名 → 原始名 → 全量扫描(双向尾部对齐)。
func (z *ZipArchive) findZipEntry(path string) *zip.File {
	if z == nil || z.file == nil {
		return nil
	}
	normalizedPath := NormalizeEntryPath(path)
	for _, entry := range z.file.File {
		if entry.Name == normalizedPath && !entry.FileInfo().IsDir() {
			return entry
		}
	}
	if path != normalizedPath {
		for _, entry := range z.file.File {
			if entry.Name == path && !entry.FileInfo().IsDir() {
				return entry
			}
		}
	}
	for _, entry := range z.file.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		name := NormalizeEntryPath(entry.Name)
		if name == normalizedPath ||
			strings.HasSuffix(name, normalizedPath) ||
			strings.HasSuffix(normalizedPath, name) {
			return entry
		}
	}
	return nil
}

func (z *ZipArchive) readEntryText(entry *zip.File) (string, error) {
	reader, err := entry.Open()
	if err != nil {
		return "", err
	}
	defer reader.Close()
	limited := io.LimitReader(reader, maxTextResourceBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return "", err
	}
	if len(raw) > maxTextResourceBytes {
		return "", errResourceTooLarge
	}
	return string(raw), nil
}

// NormalizeEntryPath 与 Java ArchiveEntryUtils.normalizeEntryPath 同语义(去 ./ 与首尾斜杠)。
func NormalizeEntryPath(path string) string {
	p := strings.ReplaceAll(path, "\\", "/")
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	for strings.HasPrefix(p, "/") {
		p = p[1:]
	}
	for strings.HasSuffix(p, "/") {
		p = p[:len(p)-1]
	}
	return strings.TrimSpace(p)
}

var classFqnPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_$]*)+$`)

// LooksLikeXmlResourceHint 判断 hint 是否像 XML 资源路径(而非方法签名)。
func LooksLikeXmlResourceHint(hint string) bool {
	h := strings.TrimSpace(hint)
	if h == "" {
		return false
	}
	// JNI 方法签名含参数描述符,不当作资源路径
	if open := strings.IndexByte(h, '('); open >= 0 && strings.IndexByte(h, ')') > open {
		return false
	}
	return strings.HasSuffix(strings.ToLower(h), ".xml")
}

// LooksLikeGoSourceHint 判断 hint 是否像 Go 源文件路径或包目录(而非方法签名)。
func LooksLikeGoSourceHint(hint string) bool {
	h := strings.TrimSpace(hint)
	if h == "" || strings.ContainsAny(h, "(:#;") {
		return false
	}
	lower := strings.ToLower(h)
	if strings.HasSuffix(lower, ".go") || strings.HasSuffix(lower, ".tmpl") {
		return true
	}
	if strings.HasSuffix(lower, ".xml") {
		return false
	}
	// 包目录形态:含路径分隔符即可(Java FQN 用 '.' 不用 '/')
	return strings.Contains(h, "/")
}

// LooksLikeClassFqnHint 判断 hint 是否像类 FQN(无方法、无 JNI 描述符);可带 .java 后缀。
func LooksLikeClassFqnHint(hint string) bool {
	h := strings.TrimSpace(hint)
	if h == "" || LooksLikeXmlResourceHint(h) {
		return false
	}
	if strings.ContainsAny(h, "()/\\") {
		return false
	}
	if strings.HasSuffix(strings.ToLower(h), ".java") {
		h = h[:len(h)-5]
	}
	return classFqnPattern.MatchString(h)
}

// NormalizeClassFqnHint 归一化类 FQN hint(去 .java 后缀)。
func NormalizeClassFqnHint(hint string) string {
	h := strings.TrimSpace(hint)
	if strings.HasSuffix(strings.ToLower(h), ".java") {
		h = h[:len(h)-5]
	}
	return h
}

// ---------------------------------------------------------------- 方法块取码

// LoadHints 取码提示(对应 Java resolveMethodBlockForNode 的 entryHint/lineHint
// 与 SupplementSourceRouter 的 ownerHint 消歧维度)。
type LoadHints struct {
	// Owner 类名消歧提示(Java 帧的 className;Go 帧为空)。
	Owner string
	// EntryFile 调用图节点携带的制品条目路径,优先于类名/包名搜索。
	EntryFile string
	// Line 声明行提示(同签名多候选时消歧)。
	Line string
}

// MethodBlockSource 按签名取方法体的唯一取码源接缝(对应 Java SupplementSourceRouter)。
// 补码取码统一经此(编排外循环进程内调用;历史 HTTP 回调已下线);实现负责内容库优先、归档兜底。
type MethodBlockSource interface {
	// LoadMethodBlock 按签名取方法体。
	LoadMethodBlock(projectID int64, archive Archive, signature string, hints LoadHints) (string, bool)
	// LoadFileText 按精确路径取文件文本(XML/Go 源等);未启用/未命中返回 false。
	LoadFileText(projectID int64, archive Archive, pathHint string) (string, bool)
}

// ArchiveMethodBlockSource 一期默认实现:不经内容库,直接归档取码。
// Go 签名经 go/parser 从 zip 内 .go 源提取(条目提示/包目录尾段/行号/参数个数消歧);
// Java 签名经轻量源码扫描建立 JNI 键索引(allLookupKeys 匹配 + 名唯一兜底 + $ 内部类回退)。
type ArchiveMethodBlockSource struct{}

// LoadFileText 一期无内容库,文件级资源由 service 直接走归档 LoadXxxResource。
func (ArchiveMethodBlockSource) LoadFileText(int64, Archive, string) (string, bool) {
	return "", false
}

// LoadMethodBlock Go/Java 签名分流(与 Java resolveMethodBlockForNode 一致)。
func (ArchiveMethodBlockSource) LoadMethodBlock(_ int64, archive Archive, signature string, hints LoadHints) (string, bool) {
	z, ok := archive.(*ZipArchive)
	if !ok || !z.IsZipReady() || signature == "" {
		return "", false
	}
	if IsGoSignature(signature) {
		return z.resolveGoMethodBlock(signature, hints)
	}
	return z.resolveJavaMethodBlock(signature, hints)
}

// ---------------------------------------------------------------- Go 方法块

// goFuncDecl 从 .go 条目解析出的函数声明视图(与 Java GoFunctionDecl 对应)。
type goFuncDecl struct {
	methodName      string
	receiver        string // 归一化形态((*T) → T)
	declarationLine int
	endLine         int
	paramCount      int // -1 表示未知
	block           string
}

// resolveGoMethodBlock 解析 Go Worker 产生的函数逻辑 ID
// (与 Java ProjectArchiveSession.resolveGoMethodBlock 同序:条目提示 → 包目录尾段
// preferred → rest;同名消歧:行号命中 > 参数个数唯一匹配 > 首个候选)。
func (z *ZipArchive) resolveGoMethodBlock(signature string, hints LoadHints) (string, bool) {
	ref := parseGoMethod(signature)
	if ref == nil || ref.method == "" {
		return "", false
	}
	receiver := normalizeGoReceiver(ref.receiver)
	targetLine := parseFrameLine(hints.Line)
	paramCount := goParamCountOfSignature(signature)
	pkgDirHint := goPackageDirHint(ref.pkg)

	if entryFile := strings.TrimSpace(hints.EntryFile); entryFile != "" {
		if entry := z.findZipEntry(entryFile); entry != nil && isGoEntryName(entry.Name) {
			if block, ok := z.extractGoMethodFromEntry(entry, ref.method, receiver, targetLine, paramCount); ok {
				return block, true
			}
		}
	}
	// 跨包同名消歧:Go 同包内函数名唯一,同名必跨包;包目录尾段与 ZIP 目录对齐的条目优先
	var preferred, rest []*zip.File
	for _, entry := range z.file.File {
		if entry.FileInfo().IsDir() || !isGoEntryName(entry.Name) {
			continue
		}
		if pkgDirHint != "" && entryBelongsToGoPackageDir(entry.Name, pkgDirHint) {
			preferred = append(preferred, entry)
		} else {
			rest = append(rest, entry)
		}
	}
	for _, entry := range preferred {
		if block, ok := z.extractGoMethodFromEntry(entry, ref.method, receiver, targetLine, paramCount); ok {
			return block, true
		}
	}
	for _, entry := range rest {
		if block, ok := z.extractGoMethodFromEntry(entry, ref.method, receiver, targetLine, paramCount); ok {
			return block, true
		}
	}
	return "", false
}

func (z *ZipArchive) extractGoMethodFromEntry(entry *zip.File,
	methodName, receiver string, targetLine *int, paramCount int) (string, bool) {
	decls := z.goDeclsForEntry(entry)
	var nearest *goFuncDecl
	var paramMatches []*goFuncDecl
	for i := range decls {
		decl := &decls[i]
		if decl.methodName != methodName {
			continue
		}
		if receiver != "" {
			// 点名方法:接收者必须一致(归一后比较)
			if decl.receiver != receiver {
				continue
			}
		} else if decl.receiver != "" {
			// 点名包级函数:跳过同名方法(Go 无重载,名字+receiver 唯一定位)
			continue
		}
		if targetLine != nil && *targetLine >= decl.declarationLine && *targetLine <= decl.endLine {
			return decl.block, true
		}
		if paramCount >= 0 && paramCount == decl.paramCount {
			paramMatches = append(paramMatches, decl)
		}
		if nearest == nil {
			nearest = decl
		}
	}
	if len(paramMatches) == 1 {
		return paramMatches[0].block, true
	}
	if nearest != nil {
		return nearest.block, true
	}
	return "", false
}

// goDeclsForEntry 解析(带缓存)一个 .go 条目的全部函数声明;经 go/parser 全量 AST,
// 接收者归一、行号与参数个数取自声明本身。
func (z *ZipArchive) goDeclsForEntry(entry *zip.File) []goFuncDecl {
	key := NormalizeEntryPath(entry.Name)
	z.mu.Lock()
	if cached, ok := z.goDeclCache[key]; ok {
		z.mu.Unlock()
		return cached
	}
	z.mu.Unlock()

	source, err := z.readEntryText(entry)
	if err != nil {
		return nil
	}
	var decls []goFuncDecl
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, key, source, parser.SkipObjectResolution)
	if err == nil {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name == nil {
				continue
			}
			receiver := ""
			if fn.Recv != nil && len(fn.Recv.List) > 0 {
				receiver = receiverTypeName(fn.Recv.List[0].Type)
			}
			start := fset.Position(fn.Pos()).Offset
			end := fset.Position(fn.End()).Offset
			if start < 0 || end > len(source) || start >= end {
				continue
			}
			decls = append(decls, goFuncDecl{
				methodName:      fn.Name.Name,
				receiver:        receiver,
				declarationLine: fset.Position(fn.Pos()).Line,
				endLine:         fset.Position(fn.End()).Line,
				paramCount:      goParamCountOfType(fn.Type),
				block:           strings.TrimRight(source[start:end], " \t\n\r"),
			})
		}
	}
	z.mu.Lock()
	z.goDeclCache[key] = decls
	z.mu.Unlock()
	return decls
}

// goParamCountOfType 源码侧参数个数(多名字字段按名字数计;无名按 1 计)。
func goParamCountOfType(fnType *ast.FuncType) int {
	if fnType == nil || fnType.Params == nil {
		return 0
	}
	count := 0
	for _, field := range fnType.Params.List {
		if len(field.Names) == 0 {
			count++
			continue
		}
		count += len(field.Names)
	}
	return count
}

// goParamCountOfSignature 从逻辑签名的 " func(...)" 段计数顶层参数;缺失返回 -1。
func goParamCountOfSignature(signature string) int {
	hash := strings.IndexByte(signature, '#')
	if hash < 0 {
		return -1
	}
	rest := signature[hash+1:]
	open := strings.Index(rest, " func(")
	if open < 0 {
		return -1
	}
	start := open + len(" func(")
	closeIdx := findMatchingCloseParen(rest, start-1)
	if closeIdx < 0 {
		return -1
	}
	params := rest[start:closeIdx]
	if strings.TrimSpace(params) == "" {
		return 0
	}
	count := 0
	depth := 0
	for _, c := range params {
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				count++
			}
		}
	}
	return count + 1
}

// goPackageDirHint 包路径尾段(github.com/x/y/internal/service → service);单段包返回该段。
func goPackageDirHint(packageName string) string {
	trimmed := strings.TrimSpace(packageName)
	if trimmed == "" {
		return ""
	}
	if slash := strings.LastIndexByte(trimmed, '/'); slash >= 0 {
		return trimmed[slash+1:]
	}
	return trimmed
}

// entryBelongsToGoPackageDir ZIP 条目是否属于给定包目录
// (路径以 <dir>/ 开头,或包含 /<dir>/;尾段相同但目录不同时退化为全扫)。
func entryBelongsToGoPackageDir(entryName, pkgDirHint string) bool {
	name := NormalizeEntryPath(entryName)
	return strings.HasPrefix(name, pkgDirHint+"/") || strings.Contains(name, "/"+pkgDirHint+"/")
}

func isGoEntryName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".go") || strings.HasSuffix(lower, ".tmpl")
}

// receiverTypeName 提取接收者类型名(剥指针与括号)。
func receiverTypeName(expr ast.Expr) string {
	switch node := expr.(type) {
	case *ast.StarExpr:
		return receiverTypeName(node.X)
	case *ast.ParenExpr:
		return receiverTypeName(node.X)
	case *ast.Ident:
		return node.Name
	default:
		return ""
	}
}

// ---------------------------------------------------------------- Java 方法块

// javaClassIndex 单个编译单元的方法块 JNI 键索引
// (对应 Java ClassParseCache:全键索引 + 方法名唯一兜底)。
type javaClassIndex struct {
	resolvedClassName string
	blocks            map[string]string
	uniqueByName      map[string]string
}

// resolveJavaMethodBlock 按链上逻辑签名解析方法块
// (与 Java resolveMethodBlock 同序:类缓存查找 → $ 内部类签名回退)。
func (z *ZipArchive) resolveJavaMethodBlock(signature string, hints LoadHints) (string, bool) {
	classFqn := ClassFqnFromSignature(signature)
	if classFqn == "" {
		return "", false
	}
	if cache := z.getOrLoadJavaClass(classFqn, hints.EntryFile); cache != nil {
		if block := z.lookupJavaMethodBlock(cache, signature); block != "" {
			return block, true
		}
	}
	// FQN 可能用点式内部类(Outer.Inner.method)而归档按 Outer$Inner 索引:改写倒数第二段重试
	if dollarSig := ToDollarInnerSignature(signature); dollarSig != "" && dollarSig != signature {
		if dollarFqn := ClassFqnFromSignature(dollarSig); dollarFqn != "" && dollarFqn != classFqn {
			if cache := z.getOrLoadJavaClass(dollarFqn, hints.EntryFile); cache != nil {
				if block := z.lookupJavaMethodBlock(cache, dollarSig); block != "" {
					return block, true
				}
			}
		}
	}
	return "", false
}

func (z *ZipArchive) lookupJavaMethodBlock(cache *javaClassIndex, logicalSignature string) string {
	for _, key := range AllLookupKeys(logicalSignature) {
		if block, ok := cache.blocks[key]; ok && block != "" {
			return block
		}
	}
	// 描述符无法完全还原时,仅方法名唯一才兜底,避免错误命中重载方法
	return cache.uniqueByName[EffectiveMethodName(logicalSignature)]
}

// getOrLoadJavaClass 加载(带缓存与失败负缓存)类编译单元;一期仅支持 zip 内 .java 源
// (.class 反编译与嵌套 jar 为二期接缝)。查找次序:条目提示 → FQN 路径 → 外围顶层类。
func (z *ZipArchive) getOrLoadJavaClass(classFqn, entryHint string) *javaClassIndex {
	z.mu.Lock()
	if cached, ok := z.javaClassCache[classFqn]; ok {
		z.mu.Unlock()
		return cached
	}
	if z.javaFailed[classFqn] {
		z.mu.Unlock()
		return nil
	}
	z.mu.Unlock()

	index := z.loadJavaClassFromZip(classFqn, entryHint)

	z.mu.Lock()
	if index != nil {
		z.javaClassCache[classFqn] = index
	} else {
		z.javaFailed[classFqn] = true
	}
	z.mu.Unlock()
	return index
}

func (z *ZipArchive) loadJavaClassFromZip(classFqn, entryHint string) *javaClassIndex {
	var entry *zip.File
	if hint := strings.TrimSpace(entryHint); hint != "" {
		if candidate := z.findZipEntry(hint); candidate != nil &&
			strings.HasSuffix(strings.ToLower(NormalizeEntryPath(candidate.Name)), ".java") {
			entry = candidate
		}
	}
	classRelPath := strings.ReplaceAll(classFqn, ".", "/")
	if entry == nil {
		entry = z.findZipEntry(classRelPath + ".java")
	}
	// Java 源码一个编译单元承载外围类与全部内部类:Outer$Inner 请求回退 Outer 源文件
	if entry == nil {
		if dollar := strings.LastIndexByte(classRelPath, '$'); dollar > 0 {
			entry = z.findZipEntry(classRelPath[:dollar] + ".java")
		}
	}
	if entry == nil {
		return nil
	}
	source, err := z.readEntryText(entry)
	if err != nil {
		return nil
	}
	parsed := ParseJavaSource(source)
	if parsed.ClassName == "" {
		return nil
	}

	blocks := map[string]string{}
	byName := map[string]string{}
	for _, method := range parsed.Methods {
		if method.Block == "" {
			continue
		}
		// 键生成宿主:方法所在类(含内部类 $ 链)与文件顶层类各生成一组
		// (JavaParser 版只按顶层类索引;此处为超集,覆盖点式/二进制内部类两种点名形态)
		owners := newOrderedSet()
		if method.OwnerClass != "" {
			owners.add(method.OwnerClass)
		}
		owners.add(parsed.ClassName)
		for _, owner := range owners.items {
			packageName := ""
			if dot := strings.LastIndexByte(owner, '.'); dot > 0 {
				packageName = owner[:dot]
			}
			for _, key := range IndexKeysForMethod(owner, method, packageName) {
				blocks[key] = method.Block
			}
			primary := GenerateFullJvmKey(owner, method.Name, method.ParamTypes, method.ReturnType)
			registerConstructorAliasKeys(blocks, owner, method.Name, primary, method.Block)
		}
		// 名唯一兜底:同名不同块视为歧义并移除(对齐 Java uniqueMethodBlocksByName)
		if previous, exists := byName[method.Name]; exists {
			if previous != method.Block {
				delete(byName, method.Name)
			}
		} else {
			byName[method.Name] = method.Block
		}
	}
	return &javaClassIndex{
		resolvedClassName: parsed.ClassName,
		blocks:            blocks,
		uniqueByName:      byName,
	}
}
