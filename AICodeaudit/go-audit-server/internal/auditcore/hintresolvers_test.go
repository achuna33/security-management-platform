package auditcore

import (
	"reflect"
	"testing"
)

func frame(sig string) *CallChainFrame { return &CallChainFrame{LogicalSignature: sig} }

func TestGoResolverExactMatchTakesLast(t *testing.T) {
	sig := "go:pkg/path#Recv.M func()"
	scope := []*CallChainFrame{frame(sig), frame(sig)}
	got := ResolveFrameByHint(LangGo, sig, scope)
	if got == nil || got.LogicalSignature != sig {
		t.Fatalf("exact match must resolve duplicate frames: %+v", got)
	}
}

func TestGoResolverRecvMethodUnique(t *testing.T) {
	scope := []*CallChainFrame{
		frame("go:other/pkg#Recv.Query func()"),
		frame("go:pkg/path#Other.Query func()"),
	}
	// 退化格式 Recv.Query:接收者匹配且链上唯一
	got := ResolveFrameByHint(LangGo, "Recv.Query", scope)
	if got == nil || got.LogicalSignature != "go:other/pkg#Recv.Query func()" {
		t.Fatalf("recv+method match failed: %+v", got)
	}
}

func TestGoResolverAmbiguousMethodOnlyReturnsNil(t *testing.T) {
	scope := []*CallChainFrame{
		frame("go:a/pkg#A.Run func()"),
		frame("go:b/pkg#B.Run func()"),
	}
	if got := ResolveFrameByHint(LangGo, "Run", scope); got != nil {
		t.Fatalf("ambiguous method-only must reject: %+v", got)
	}
}

func TestGoResolverLineDisambiguation(t *testing.T) {
	withLine := frame("go:a/pkg#A.Run func()")
	withLine.Line = "12"
	other := frame("go:b/pkg#B.Run func()")
	other.Line = "34"
	scope := []*CallChainFrame{withLine, other}
	got := ResolveFrameByHint(LangGo, "Run@L34", scope)
	if got == nil || got.LogicalSignature != "go:b/pkg#B.Run func()" {
		t.Fatalf("line disambiguation failed: %+v", got)
	}
}

func TestGoResolverPointerReceiverNormalized(t *testing.T) {
	scope := []*CallChainFrame{frame("go:pkg#T.M func()")}
	if got := ResolveFrameByHint(LangGo, "(*T).M", scope); got == nil {
		t.Fatal("pointer receiver form must match value receiver frame")
	}
}

func TestGoFallbackCandidatesVariants(t *testing.T) {
	got := goFallbackCandidates("go:pkg/path#Recv.M func(a string) error@L42")
	want := []string{
		"go:pkg/path#Recv.M func(a string) error@L42",
		"go:pkg/path#Recv.M func(a string) error",
		"go:pkg/path#Recv.M",
		"pkg/path#Recv.M func(a string) error",
		"pkg/path#Recv.M",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("variants mismatch:\n got: %v\nwant: %v", got, want)
	}
}

func TestGoFallbackCandidatesPointerNormalization(t *testing.T) {
	got := goFallbackCandidates("go:pkg#(*Recv).M func()")
	want := []string{
		"go:pkg#(*Recv).M func()",
		"go:pkg#(*Recv).M",
		"pkg#(*Recv).M func()",
		"pkg#(*Recv).M",
		"go:pkg#Recv.M",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("pointer variants mismatch:\n got: %v\nwant: %v", got, want)
	}
}

func TestJavaResolverExactAndClassMethod(t *testing.T) {
	scope := []*CallChainFrame{
		{LogicalSignature: "com.foo.Bar.baz(I)V", ClassName: "com.foo.Bar", MethodName: "baz"},
	}
	if got := ResolveFrameByHint("java", "com.foo.Bar.baz(I)V", scope); got == nil {
		t.Fatal("java exact match failed")
	}
	if got := ResolveFrameByHint("java", "com.foo.Bar.baz", scope); got == nil {
		t.Fatal("java class.method match failed")
	}
	if got := ResolveFrameByHint("java", "baz", scope); got == nil {
		t.Fatal("java method-only unique match failed")
	}
}

func TestJavaResolverMethodOnlyAmbiguousReturnsNil(t *testing.T) {
	scope := []*CallChainFrame{
		{LogicalSignature: "com.foo.Bar.baz(I)V", ClassName: "com.foo.Bar", MethodName: "baz"},
		{LogicalSignature: "com.foo.Baz.baz(I)V", ClassName: "com.foo.Baz", MethodName: "baz"},
	}
	if got := ResolveFrameByHint("java", "baz", scope); got != nil {
		t.Fatalf("ambiguous java method-only must reject: %+v", got)
	}
}

func TestJavaFallbackCandidatesInnerClassVariants(t *testing.T) {
	ctx := &AuditContext{ChainFrames: []*CallChainFrame{
		frame("com.foo.Bar.baz(I)V"),
	}}
	got := FallbackCandidates("Bar.baz(I)V", ctx)
	want := []string{
		"Bar.baz(I)V",
		"com.foo.Bar.baz(I)V",
		"com.foo.Bar$Bar.baz(I)V",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("variants mismatch:\n got: %v\nwant: %v", got, want)
	}
}

func TestPhpResolverLogicalSignature(t *testing.T) {
	scope := []*CallChainFrame{frame("php:src/Controller/UserController.php#findUser#88")}
	if got := ResolveFrameByHint(LangPHP, "php:src/Controller/UserController.php#findUser#88", scope); got == nil {
		t.Fatal("php exact match failed")
	}
	if got := ResolveFrameByHint(LangPHP, "UserController::findUser", scope); got == nil {
		t.Fatal("php class::method match failed")
	}
	if got := ResolveFrameByHint(LangPHP, "findUser", scope); got == nil {
		t.Fatal("php method-only match failed")
	}
	// 纯文件路径不参与帧解析
	if got := ResolveFrameByHint(LangPHP, "src/Controller/UserController.php", scope); got != nil {
		t.Fatalf("file-only hint must not resolve frame: %+v", got)
	}
}

func TestPhpFallbackCandidates(t *testing.T) {
	got := phpFallbackCandidates("php:src/A.php#run#12")
	want := []string{
		"php:src/A.php#run#12",
		"src/A.php#run#12",
		"php:src/A.php#run",
		"src/A.php#run",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("variants mismatch:\n got: %v\nwant: %v", got, want)
	}
}

func TestResolverSelectionByHintPrefix(t *testing.T) {
	// hint 前缀优先于上下文语言:java 上下文中的 go: hint 走 Go 解析器
	goScope := []*CallChainFrame{frame("go:pkg#Run func()")}
	if got := ResolveFrameByHint("java", "go:pkg#Run func()", goScope); got == nil {
		t.Fatal("go hint must be routed to go resolver regardless of context language")
	}
	// php hint 含 :: 时优先 PHP 解析器
	phpScope := []*CallChainFrame{frame("php:app/User.php#index#3")}
	if got := ResolveFrameByHint("", "User::index", phpScope); got == nil {
		t.Fatal(":: hint must be routed to php resolver")
	}
}

func TestResolveFrameByHintDispatchFromContext(t *testing.T) {
	ctx := &AuditContext{
		Language:    LangGo,
		ChainFrames: []*CallChainFrame{frame("go:pkg#Svc.Run func()")},
	}
	if got := ctx.ResolveFrameByMethodHint("Svc.Run"); got == nil {
		t.Fatal("context dispatch failed")
	}
	// 空白 hint 拒绝
	if got := ctx.ResolveFrameByMethodHint("   "); got != nil {
		t.Fatalf("blank hint must return nil: %+v", got)
	}
}

func TestApplyMethodBlockToFrameUpdatesAllLists(t *testing.T) {
	sig := "go:pkg#Run func()"
	chain := []*CallChainFrame{{LogicalSignature: sig}}
	related := []*CallChainFrame{{LogicalSignature: sig}}
	ctx := &AuditContext{ChainFrames: chain, RelatedFrames: related}
	ctx.ApplyMethodBlockToFrame(chain[0], "func Run() {}")
	if chain[0].MethodBlock != "func Run() {}" || !chain[0].FullCode || chain[0].CodeSource != CodeSourceProject {
		t.Fatalf("chain frame not updated: %+v", chain[0])
	}
	if related[0].MethodBlock != "func Run() {}" {
		t.Fatalf("related frame not updated: %+v", related[0])
	}
}

func TestSupplementFenceFallbacks(t *testing.T) {
	if got := (&AuditContext{Language: LangGo}).SupplementFence(); got != "go" {
		t.Fatalf("go fence mismatch: %s", got)
	}
	if got := (&AuditContext{Language: LangPHP}).SupplementFence(); got != "php" {
		t.Fatalf("php fence mismatch: %s", got)
	}
	if got := (&AuditContext{}).SupplementFence(); got != "java" {
		t.Fatalf("default fence mismatch: %s", got)
	}
	if got := (&AuditContext{Dialect: &AuditDialect{SupplementFence: " go "}}).SupplementFence(); got != "go" {
		t.Fatalf("dialect fence mismatch: %s", got)
	}
}
