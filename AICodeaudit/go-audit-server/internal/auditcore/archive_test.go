package auditcore

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testGoRepository = `package pathtraversal

import "os"

type VulnerableRepository struct{}

func (r *VulnerableRepository) ReadFile(filename string) ([]byte, error) {
	target := baseDir + "/" + filename
	return os.ReadFile(target)
}

func OpenConfig(name string) ([]byte, error) {
	return os.ReadFile(name)
}
`

const testJavaSource = `package com.example;

import java.util.List;

public class UserUtil {

	private final String cfg;

	public UserUtil(String cfg) {
		this.cfg = cfg;
	}

	public String mask(String raw) {
		return raw + cfg;
	}

	public List<String> list(int offset) {
		return java.util.Collections.emptyList();
	}

	static class Helper {
		public int compute(int value) {
			return value * 2;
		}
	}
}
`

const testXmlResource = `<mapper namespace="UserMapper"><select id="find">SELECT 1</select></mapper>`

func buildTestZip(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "project.zip")
	out, err := os.Create(path)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	defer out.Close()
	w := zip.NewWriter(out)
	files := []struct{ name, content string }{
		{"go_vuln/vulnerabilities/03/repository.go", testGoRepository},
		// 无模块前缀副本:验证包目录尾段对齐(逻辑 ID 带 go_vuln/ 前缀而制品条目不带)
		{"vulnerabilities/03/repository.go", testGoRepository},
		{"src/main/resources/mapper/UserMapper.xml", testXmlResource},
		{"com/example/UserUtil.java", testJavaSource},
	}
	for _, f := range files {
		entry, err := w.Create(f.name)
		if err != nil {
			t.Fatalf("create entry %s: %v", f.name, err)
		}
		if _, err := entry.Write([]byte(f.content)); err != nil {
			t.Fatalf("write entry %s: %v", f.name, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return path
}

func openTestArchive(t *testing.T) *ZipArchive {
	t.Helper()
	archive, err := OpenZipArchive(buildTestZip(t))
	if err != nil {
		t.Fatalf("open archive: %v", err)
	}
	t.Cleanup(func() { _ = archive.Close() })
	return archive
}

func TestZipArchiveLoadXmlResource(t *testing.T) {
	archive := openTestArchive(t)
	resource := archive.LoadXMLResource("UserMapper.xml") // 尾部对齐命中
	if resource == nil {
		t.Fatal("expected xml resource resolved by suffix alignment")
	}
	if !strings.Contains(resource.Content, "<mapper") {
		t.Fatalf("content mismatch: %s", resource.Content)
	}
	if archive.LoadXMLResource("missing.xml") != nil {
		t.Fatal("missing xml must return nil")
	}
}

func TestZipArchiveLoadGoSourceFileAndPackage(t *testing.T) {
	archive := openTestArchive(t)
	file := archive.LoadGoSourceResource("go_vuln/vulnerabilities/03/repository.go")
	if file == nil || !strings.Contains(file.Content, "VulnerableRepository") {
		t.Fatalf("go file resource mismatch: %+v", file)
	}
	pkg := archive.LoadGoSourceResource("go_vuln/vulnerabilities/03")
	if pkg == nil || !strings.Contains(pkg.Content, "OpenConfig") {
		t.Fatalf("go package resource mismatch: %+v", pkg)
	}
	if pkg.EntryPath != "go_vuln/vulnerabilities/03/" {
		t.Fatalf("package entry path mismatch: %s", pkg.EntryPath)
	}
}

func TestZipArchiveLoadClassSource(t *testing.T) {
	archive := openTestArchive(t)
	resource := archive.LoadClassSource("com.example.UserUtil")
	if resource == nil || !strings.Contains(resource.Content, "class UserUtil") {
		t.Fatalf("class source mismatch: %+v", resource)
	}
}

func TestHintDetectors(t *testing.T) {
	cases := []struct {
		hint  string
		xml   bool
		goSrc bool
		class bool
	}{
		{"src/main/resources/mapper/UserMapper.xml", true, false, false},
		{"internal/service/user.go", false, true, false},
		{"internal/service", false, true, false},
		{"com.example.UserUtil", false, false, true},
		{"com.example.UserUtil.java", false, false, true},
		{"com.example.Svc#query(java.lang.String)", false, false, false},
		{"go:pkg#Recv.M func()", false, false, false},
		{"php:src/A.php#run#12", false, false, false},
	}
	for _, c := range cases {
		if got := LooksLikeXmlResourceHint(c.hint); got != c.xml {
			t.Errorf("LooksLikeXmlResourceHint(%q)=%v want %v", c.hint, got, c.xml)
		}
		if got := LooksLikeGoSourceHint(c.hint); got != c.goSrc {
			t.Errorf("LooksLikeGoSourceHint(%q)=%v want %v", c.hint, got, c.goSrc)
		}
		if got := LooksLikeClassFqnHint(c.hint); got != c.class {
			t.Errorf("LooksLikeClassFqnHint(%q)=%v want %v", c.hint, got, c.class)
		}
	}
}

func TestNormalizeEntryPath(t *testing.T) {
	cases := map[string]string{
		"./a/b.go": "a/b.go",
		"/a/b.go":  "a/b.go",
		"a\\b.go":  "a/b.go",
		"a/b.go/":  "a/b.go",
	}
	for in, want := range cases {
		if got := NormalizeEntryPath(in); got != want {
			t.Errorf("NormalizeEntryPath(%q)=%q want %q", in, got, want)
		}
	}
}

func TestArchiveMethodBlockSourceExtractsMethod(t *testing.T) {
	archive := openTestArchive(t)
	source := ArchiveMethodBlockSource{}

	sig := "go:go_vuln/vulnerabilities/03#VulnerableRepository.ReadFile func(filename string) ([]byte, error)"
	block, ok := source.LoadMethodBlock(1, archive, sig, LoadHints{})
	if !ok {
		t.Fatal("expected method block extracted from zip")
	}
	if !strings.Contains(block, "func (r *VulnerableRepository) ReadFile(filename string) ([]byte, error) {") ||
		!strings.Contains(block, "os.ReadFile(target)") ||
		!strings.HasSuffix(block, "}") {
		t.Fatalf("method block malformed:\n%s", block)
	}

	// 包级函数
	if _, ok := source.LoadMethodBlock(1, archive, "go:go_vuln/vulnerabilities/03#OpenConfig func(name string) ([]byte, error)", LoadHints{}); !ok {
		t.Fatal("expected package-level function extracted")
	}

	// 退化候选(剥 func 段)同样命中
	if _, ok := source.LoadMethodBlock(1, archive, "go:go_vuln/vulnerabilities/03#VulnerableRepository.ReadFile", LoadHints{}); !ok {
		t.Fatal("expected stripped variant to hit")
	}

	// 不存在的方法
	if _, ok := source.LoadMethodBlock(1, archive, "go:go_vuln/vulnerabilities/03#VulnerableRepository.Nope func()", LoadHints{}); ok {
		t.Fatal("expected miss for unknown method")
	}
}

func TestFormatCodeBlocksFrameHeader(t *testing.T) {
	frame := &CallChainFrame{
		Index:            2,
		Role:             RoleSink,
		ClassName:        "com.example.Svc",
		MethodName:       "query",
		File:             "Svc.java",
		Line:             "42",
		LogicalSignature: "com.example.Svc#query",
		MethodBlock:      "// body",
		FullCode:         true,
	}
	got := FormatCodeBlocks([]*CallChainFrame{frame}, nil)
	want := "### Frame 3 [Sink] com.example.Svc.query — Svc.java:42\n" +
		"签名: com.example.Svc#query\n// body"
	if got != want {
		t.Fatalf("code block mismatch:\n got: %q\nwant: %q", got, want)
	}
}

func TestBuildMissingNotice(t *testing.T) {
	got := BuildMissingNotice(&CallChainFrame{LogicalSignature: "sig"})
	if got != "【未在项目代码包中找到: sig】\n" {
		t.Fatalf("missing notice mismatch: %q", got)
	}
}

func TestJavaMethodBlockResolution(t *testing.T) {
	archive := openTestArchive(t)
	source := ArchiveMethodBlockSource{}

	// 常规方法:完整 JNI 键命中
	block, ok := source.LoadMethodBlock(1, archive,
		"com.example.UserUtil.mask(Ljava/lang/String;)Ljava/lang/String;", LoadHints{})
	if !ok || !strings.Contains(block, "return raw + cfg;") {
		t.Fatalf("java method block mismatch:\n%s (ok=%v)", block, ok)
	}

	// 构造函数:空方法名 / <init> / 类简单名三种形态都命中别名
	for _, sig := range []string{
		"com.example.UserUtil.(Ljava/lang/String;)V",
		"com.example.UserUtil.<init>(Ljava/lang/String;)V",
		"com.example.UserUtil.UserUtil(Ljava/lang/String;)V",
	} {
		if block, ok := source.LoadMethodBlock(1, archive, sig, LoadHints{}); !ok ||
			!strings.Contains(block, "this.cfg = cfg;") {
			t.Fatalf("constructor form %s mismatch:\n%s (ok=%v)", sig, block, ok)
		}
	}

	// 内部类:点式 FQN 经 $ 改写回退命中(键按宿主类 Outer$Inner 生成)
	block, ok = source.LoadMethodBlock(1, archive,
		"com.example.UserUtil.Helper.compute(I)I", LoadHints{})
	if !ok || !strings.Contains(block, "return value * 2;") {
		t.Fatalf("inner-class method mismatch:\n%s (ok=%v)", block, ok)
	}

	// 名唯一兜底:描述符无法对齐时仅方法名唯一允许回退
	block, ok = source.LoadMethodBlock(1, archive,
		"com.example.UserUtil.list(Lcom/Unknown/Type;)Ljava/util/List;", LoadHints{})
	if !ok || !strings.Contains(block, "Collections.emptyList()") {
		t.Fatalf("name-unique fallback mismatch:\n%s (ok=%v)", block, ok)
	}

	// 未命中:不存在的方法
	if _, ok := source.LoadMethodBlock(1, archive, "com.example.UserUtil.nope(I)I", LoadHints{}); ok {
		t.Fatal("expected miss for unknown java method")
	}
}

func TestGoMethodBlockWithoutModulePrefix(t *testing.T) {
	// 逻辑 ID 的包路径带模块前缀(go_vuln/...),归档条目常不带:
	// 包目录尾段("03")对齐命中,验证与 Java pkgDirHint 同语义。
	archive := openTestArchive(t)
	source := ArchiveMethodBlockSource{}
	sig := "go:go_vuln/vulnerabilities/03#VulnerableRepository.ReadFile func(filename string) ([]byte, error)"
	block, ok := source.LoadMethodBlock(1, archive, sig, LoadHints{})
	if !ok || !strings.Contains(block, "os.ReadFile(target)") {
		t.Fatalf("no-module-prefix lookup mismatch:\n%s (ok=%v)", block, ok)
	}
}

func TestGoMethodBlockEntryHintPriority(t *testing.T) {
	archive := openTestArchive(t)
	source := ArchiveMethodBlockSource{}
	sig := "go:go_vuln/vulnerabilities/03#OpenConfig func(name string) ([]byte, error)"
	// 条目提示直接指向文件,优先于包目录扫描
	block, ok := source.LoadMethodBlock(1, archive, sig, LoadHints{
		EntryFile: "vulnerabilities/03/repository.go",
	})
	if !ok || !strings.Contains(block, "func OpenConfig") {
		t.Fatalf("entry hint priority mismatch:\n%s (ok=%v)", block, ok)
	}
}

func TestGoMethodBlockReceiverDisambiguation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disambig.zip")
	out, err := os.Create(path)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	defer out.Close()
	w := zip.NewWriter(out)
	first := "package p\n\ntype A struct{}\n\nfunc (a A) Run() string {\n\treturn \"a-run\"\n}\n\ntype B struct{}\n\nfunc (b B) Run() string {\n\treturn \"b-run\"\n}\n"
	second := "package p\n\nfunc Other() {}\n"
	for _, f := range []struct{ name, content string }{
		{"pkg/a.go", first},
		{"pkg/b.go", second},
	} {
		entry, err := w.Create(f.name)
		if err != nil {
			t.Fatalf("create entry: %v", err)
		}
		if _, err := entry.Write([]byte(f.content)); err != nil {
			t.Fatalf("write entry: %v", err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	archive, err := OpenZipArchive(path)
	if err != nil {
		t.Fatalf("open archive: %v", err)
	}
	defer archive.Close()
	source := ArchiveMethodBlockSource{}

	// 同条目内同名方法:接收者归一比较(值/指针等价),逐条目择优
	if block, ok := source.LoadMethodBlock(1, archive, "go:mod/pkg#A.Run func() string", LoadHints{}); !ok ||
		!strings.Contains(block, "return \"a-run\"") {
		t.Fatalf("receiver A mismatch:\n%s (ok=%v)", block, ok)
	}
	if block, ok := source.LoadMethodBlock(1, archive, "go:mod/pkg#(*B).Run func() string", LoadHints{}); !ok ||
		!strings.Contains(block, "return \"b-run\"") {
		t.Fatalf("pointer receiver B mismatch:\n%s (ok=%v)", block, ok)
	}
	// 点名包级函数 Run:同名方法全部跳过 → 条目内无候选
	if _, ok := source.LoadMethodBlock(1, archive, "go:mod/pkg#Run func() string", LoadHints{}); ok {
		t.Fatal("package-level lookup must skip same-name methods")
	}
	// 首条目无同名声明 → 继续扫描后续条目
	if block, ok := source.LoadMethodBlock(1, archive, "go:mod/pkg#Other func()", LoadHints{}); !ok ||
		!strings.Contains(block, "func Other() {}") {
		t.Fatalf("rest-scan mismatch:\n%s (ok=%v)", block, ok)
	}
}
