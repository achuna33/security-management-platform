package supplement

import (
	"strings"
	"testing"

	"com.codeaudit/go-audit-server/internal/auditcore"
)

// fakeArchive 测试用归档桩:按 hint 形态返回预置资源,精确键优先、尾部对齐兜底
// (模拟 ArchiveEntryUtils.findZipEntry 的双向尾部对齐语义)。
type fakeArchive struct {
	xml   map[string]string
	goSrc map[string]string
	class map[string]string
}

func lookupAligned(entries map[string]string, hint string) (string, string, bool) {
	hint = strings.TrimSpace(hint)
	if content, ok := entries[hint]; ok {
		return hint, content, true
	}
	for path, content := range entries {
		if strings.HasSuffix(path, hint) || strings.HasSuffix(hint, path) {
			return path, content, true
		}
	}
	return "", "", false
}

func (f *fakeArchive) IsZipReady() bool { return true }

func (f *fakeArchive) LoadXMLResource(pathHint string) *auditcore.TextResource {
	if !auditcore.LooksLikeXmlResourceHint(pathHint) {
		return nil
	}
	if path, content, ok := lookupAligned(f.xml, pathHint); ok {
		return &auditcore.TextResource{EntryPath: path, Content: content}
	}
	return nil
}

func (f *fakeArchive) LoadGoSourceResource(pathHint string) *auditcore.TextResource {
	if !auditcore.LooksLikeGoSourceHint(pathHint) {
		return nil
	}
	if path, content, ok := lookupAligned(f.goSrc, pathHint); ok {
		return &auditcore.TextResource{EntryPath: path, Content: content}
	}
	return nil
}

func (f *fakeArchive) LoadClassSource(classHint string) *auditcore.TextResource {
	if !auditcore.LooksLikeClassFqnHint(classHint) {
		return nil
	}
	fqn := auditcore.NormalizeClassFqnHint(classHint)
	if content, ok := f.class[fqn]; ok {
		return &auditcore.TextResource{EntryPath: fqn, Content: content}
	}
	return nil
}

// stubMethodBlockSource 方法块取码桩。
type stubMethodBlockSource struct {
	blocks map[string]string
	files  map[string]string
}

func (s *stubMethodBlockSource) LoadMethodBlock(_ int64, _ auditcore.Archive, signature string, _ auditcore.LoadHints) (string, bool) {
	block, ok := s.blocks[signature]
	return block, ok
}

func (s *stubMethodBlockSource) LoadFileText(_ int64, _ auditcore.Archive, pathHint string) (string, bool) {
	text, ok := s.files[pathHint]
	return text, ok
}

func TestResolveNilContextReturnsNotOK(t *testing.T) {
	result := NewMethodService().Resolve(nil, nil, nil, &Request{})
	if result.OK {
		t.Fatal("expected ok=false for nil context")
	}
	if result.MaxPerRound != MaxMethodsPerRound || result.TotalSent != 0 {
		t.Fatalf("quota mismatch: %+v", result)
	}
}

func TestResolveEmptyHintsGuidanceOnly(t *testing.T) {
	result := NewMethodService().Resolve(&auditcore.AuditContext{}, nil, nil, &Request{})
	if !result.OK || result.Guidance != auditcore.EmptyRequestedMethodsGuidance {
		t.Fatalf("expected empty-request guidance, got: %+v", result)
	}
	if result.SupplementText != auditcore.EmptyRequestedMethodsGuidance {
		t.Fatal("guidance-only result must echo guidance as supplementText")
	}
	if len(result.Items) != 0 || result.TotalSent != 0 {
		t.Fatalf("guidance-only must be item-less: %+v", result)
	}
}

func goFrame(sig, method, block string) *auditcore.CallChainFrame {
	return &auditcore.CallChainFrame{
		LogicalSignature: sig,
		MethodName:       method,
		Role:             auditcore.RoleSink,
		MethodBlock:      block,
	}
}

func TestResolveFramePathFound(t *testing.T) {
	sig := "go:go_vuln/vulnerabilities/03_path_traversal#VulnerableRepository.ReadFile func(filename string) ([]byte, error)"
	ctx := &auditcore.AuditContext{
		Language:    auditcore.LangGo,
		ChainFrames: []*auditcore.CallChainFrame{goFrame(sig, "ReadFile", "func (r *VulnerableRepository) ReadFile(filename string) ([]byte, error) {\n\treturn nil\n}")},
	}
	result := NewMethodService().Resolve(ctx, nil, nil, &Request{RequestedMethods: []string{sig}})
	if !result.OK || len(result.Items) != 1 {
		t.Fatalf("expected single FOUND item: %+v", result)
	}
	item := result.Items[0]
	if item.Status != StatusFound || item.Message != "已补充方法实现" {
		t.Fatalf("item mismatch: %+v", item)
	}
	if result.SentThisRound != 1 || result.TotalSent != 1 {
		t.Fatalf("quota mismatch: %+v", result)
	}
	if !strings.Contains(result.SupplementText, "### Frame 1 [Sink]") ||
		!strings.Contains(result.SupplementText, "签名: "+sig) {
		t.Fatalf("supplement text malformed:\n%s", result.SupplementText)
	}
	// 补码成功后帧被标记为全量代码
	if !ctx.ChainFrames[0].FullCode {
		t.Fatal("frame must be marked full-code after supplement")
	}
}

func TestResolveAlreadySentDuplicateGuidance(t *testing.T) {
	sig := "com.example.UserService#findByName(java.lang.String)"
	ctx := &auditcore.AuditContext{
		ChainFrames: []*auditcore.CallChainFrame{goFrame(sig, "findByName", "public User findByName(String name) { return null; }")},
	}
	supplemented := NewStringSet(sig)
	result := NewMethodService().Resolve(ctx, nil, nil, &Request{
		RequestedMethods:    []string{sig},
		AlreadySupplemented: supplemented,
	})
	if !result.OK || result.Guidance != auditcore.DuplicateRequestedMethodsGuidance {
		t.Fatalf("expected duplicate guidance: %+v", result)
	}
	if len(result.Items) != 1 || result.Items[0].Status != StatusAlreadySent {
		t.Fatalf("expected ALREADY_SENT item: %+v", result.Items)
	}
	if result.Items[0].Message != "本会话已补发过该方法" {
		t.Fatalf("message mismatch: %s", result.Items[0].Message)
	}
}

func TestResolveAmbiguousExactMatch(t *testing.T) {
	ctx := &auditcore.AuditContext{
		ChainFrames: []*auditcore.CallChainFrame{
			goFrame("com.example.Foo#query(java.lang.String)", "query", "block-a"),
			goFrame("com.example.Bar#query(java.lang.String)", "query", "block-b"),
		},
	}
	// hint "query(java.lang.String)" 与两个不同签名尾部对齐 → AMBIGUOUS
	result := NewMethodService().Resolve(ctx, nil, nil, &Request{RequestedMethods: []string{"query(java.lang.String)"}})
	if len(result.Items) != 1 || result.Items[0].Status != StatusAmbiguous {
		t.Fatalf("expected AMBIGUOUS: %+v", result.Items)
	}
	if result.Items[0].Message != "签名匹配到多个候选，拒绝猜测: 2" {
		t.Fatalf("message mismatch: %s", result.Items[0].Message)
	}
	if result.SentThisRound != 0 || result.SupplementText != "" {
		t.Fatalf("ambiguous round must send nothing: %+v", result)
	}
}

func TestResolveQuotaCapsAtEightPerRound(t *testing.T) {
	var frames []*auditcore.CallChainFrame
	var hints []string
	for i := 0; i < 10; i++ {
		sig := "com.example.Svc#m" + string(rune('a'+i)) + "()"
		frames = append(frames, goFrame(sig, "m"+string(rune('a'+i)), "// block "+sig))
		hints = append(hints, sig)
	}
	ctx := &auditcore.AuditContext{ChainFrames: frames}
	result := NewMethodService().Resolve(ctx, nil, nil, &Request{RequestedMethods: hints})
	if len(result.Items) != MaxMethodsPerRound {
		t.Fatalf("expected %d items, got %d", MaxMethodsPerRound, len(result.Items))
	}
	if result.SentThisRound != MaxMethodsPerRound || result.TotalSent != MaxMethodsPerRound {
		t.Fatalf("quota mismatch: %+v", result)
	}
	if result.MaxPerRound != MaxMethodsPerRound {
		t.Fatalf("maxPerRound mismatch: %d", result.MaxPerRound)
	}
}

func TestResolveLegacyMethodField(t *testing.T) {
	sig := "com.example.UserService#findByName(java.lang.String)"
	ctx := &auditcore.AuditContext{
		ChainFrames: []*auditcore.CallChainFrame{goFrame(sig, "findByName", "// body")},
	}
	result := NewMethodService().Resolve(ctx, nil, nil, &Request{LegacyMethod: " " + sig + " "})
	if len(result.Items) != 1 || result.Items[0].Status != StatusFound {
		t.Fatalf("legacy method field must resolve: %+v", result.Items)
	}
}

func TestResolveXmlResourceFallback(t *testing.T) {
	archive := &fakeArchive{xml: map[string]string{
		"src/main/resources/mapper/UserMapper.xml": "<mapper>...</mapper>",
	}}
	supplemented := NewStringSet()
	result := NewMethodService().Resolve(&auditcore.AuditContext{}, archive, nil, &Request{
		RequestedMethods:    []string{"UserMapper.xml"},
		AlreadySupplemented: supplemented,
	})
	item := result.Items[0]
	if item.Status != StatusFound || item.Message != "已补充 XML 资源文件" {
		t.Fatalf("xml fallback mismatch: %+v", item)
	}
	if !strings.Contains(result.SupplementText, "### 补充资源文件: src/main/resources/mapper/UserMapper.xml") ||
		!strings.Contains(result.SupplementText, "```xml") {
		t.Fatalf("xml chunk malformed:\n%s", result.SupplementText)
	}
	// 二次请求同一资源 → ALREADY_SENT
	second := NewMethodService().Resolve(&auditcore.AuditContext{}, archive, nil, &Request{
		RequestedMethods:    []string{"UserMapper.xml"},
		AlreadySupplemented: supplemented,
	})
	if second.Items[0].Status != StatusAlreadySent {
		t.Fatalf("expected ALREADY_SENT on repeat: %+v", second.Items[0])
	}
}

func TestResolveGoSourceFallbackAndPackageDir(t *testing.T) {
	archive := &fakeArchive{goSrc: map[string]string{
		"internal/service/user.go": "package service\n",
	}}
	result := NewMethodService().Resolve(&auditcore.AuditContext{}, archive, nil, &Request{
		RequestedMethods: []string{"internal/service/user.go"},
	})
	item := result.Items[0]
	if item.Status != StatusFound || item.Message != "已补充 Go 源码" {
		t.Fatalf("go source fallback mismatch: %+v", item)
	}
	if !strings.Contains(result.SupplementText, "### 补充 Go 源码: internal/service/user.go") {
		t.Fatalf("go chunk malformed:\n%s", result.SupplementText)
	}
}

func TestResolveClassSourceFallback(t *testing.T) {
	archive := &fakeArchive{class: map[string]string{
		"com.example.UserUtil": "public class UserUtil {}",
	}}
	result := NewMethodService().Resolve(&auditcore.AuditContext{}, archive, nil, &Request{
		RequestedMethods: []string{"com.example.UserUtil"},
	})
	item := result.Items[0]
	if item.Status != StatusFound || item.Message != "已补充类完整源码" {
		t.Fatalf("class fallback mismatch: %+v", item)
	}
	if !strings.Contains(result.SupplementText, "### 补充类源码: com.example.UserUtil") {
		t.Fatalf("class chunk malformed:\n%s", result.SupplementText)
	}
}

func TestResolveOutOfClosureMessage(t *testing.T) {
	result := NewMethodService().Resolve(&auditcore.AuditContext{}, &fakeArchive{}, &stubMethodBlockSource{}, &Request{
		RequestedMethods: []string{"com.example.Nowhere#missing()"},
	})
	item := result.Items[0]
	if item.Status != StatusOutOfClosure {
		t.Fatalf("expected OUT_OF_CLOSURE: %+v", item)
	}
	want := "【无法提供请求方法: com.example.Nowhere#missing()；未在项目代码包中找到该方法的实现】"
	if item.Message != want {
		t.Fatalf("message mismatch:\n got: %s\nwant: %s", item.Message, want)
	}
}

func TestResolveArchiveFallbackMethodBlockWithLabel(t *testing.T) {
	// 帧不命中(链上只有 other 方法),但归档候选签名命中方法体
	// → FOUND(经归档回退),带「hint → 候选」标签
	blocks := &stubMethodBlockSource{blocks: map[string]string{
		"com.example.UserService.findByName(java.lang.String)": "public User findByName(String name) { return dao.find(name); }",
	}}
	// 链上帧只为候选生成提供顶层类 FQN(com.example.UserService),方法名故意不匹配
	ctx := &auditcore.AuditContext{
		Language: "java",
		ChainFrames: []*auditcore.CallChainFrame{
			{LogicalSignature: "com.example.UserService.other(I)V", ClassName: "com.example.UserService", MethodName: "other"},
		},
	}
	result := NewMethodService().Resolve(ctx, &fakeArchive{}, blocks, &Request{
		RequestedMethods: []string{"UserService.findByName(java.lang.String)"},
	})
	if len(result.Items) != 1 {
		t.Fatalf("expected single item: %+v", result.Items)
	}
	item := result.Items[0]
	if item.Status != StatusFound || item.Message != "经归档回退取到方法实现" {
		t.Fatalf("archive fallback mismatch: %+v", item)
	}
	if !strings.Contains(result.SupplementText,
		"### 补充方法实现: UserService.findByName(java.lang.String) → com.example.UserService.findByName(java.lang.String)") {
		t.Fatalf("label mismatch:\n%s", result.SupplementText)
	}
	if !strings.Contains(result.SupplementText, "```java") {
		t.Fatalf("fence mismatch:\n%s", result.SupplementText)
	}
}

func TestCollectHintsMergesAndTrims(t *testing.T) {
	// requestedMethods 非空时 legacy 字段不参与(与 Java collectHints 一致)
	hints := CollectHints(&Request{
		RequestedMethods: []string{" a ", "", "b"},
		LegacyMethod:     "legacy",
	})
	if len(hints) != 2 || hints[0] != "a" || hints[1] != "b" {
		t.Fatalf("hints mismatch: %v", hints)
	}
	// requestedMethods 全空/空白时回退 legacy
	fallback := CollectHints(&Request{
		RequestedMethods: []string{" ", ""},
		LegacyMethod:     "legacy",
	})
	if len(fallback) != 1 || fallback[0] != "legacy" {
		t.Fatalf("legacy fallback mismatch: %v", fallback)
	}
	if only := CollectHints(&Request{LegacyMethod: "m"}); len(only) != 1 || only[0] != "m" {
		t.Fatalf("legacy-only mismatch: %v", only)
	}
	if none := CollectHints(&Request{}); len(none) != 0 {
		t.Fatalf("empty mismatch: %v", none)
	}
}

func TestStringSetOrderAndDedup(t *testing.T) {
	set := NewStringSet("a", "b", "a")
	set.Add("c")
	set.Add("b")
	got := set.Items()
	if len(got) != 3 || got[0] != "a" || got[1] != "b" || got[2] != "c" {
		t.Fatalf("insertion order broken: %v", got)
	}
	if !set.Contains("a") || set.Contains("z") || set.Len() != 3 {
		t.Fatal("set semantics broken")
	}
}
