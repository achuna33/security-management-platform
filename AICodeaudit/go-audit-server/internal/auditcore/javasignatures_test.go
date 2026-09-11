package auditcore

import (
	"reflect"
	"testing"
)

func TestNormalizeSignatureConstructorEmptyName(t *testing.T) {
	if got := NormalizeSignature("com.x.Foo.(Ljava/lang/String;)V"); got != "com.x.Foo.<init>(Ljava/lang/String;)V" {
		t.Fatalf("normalize mismatch: %s", got)
	}
	if got := NormalizeSignature("com.x.Foo.bar(I)V"); got != "com.x.Foo.bar(I)V" {
		t.Fatalf("non-constructor must stay unchanged: %s", got)
	}
}

func TestStripReturnDescriptor(t *testing.T) {
	if got := StripReturnDescriptor("com.x.Foo.bar(I)V"); got != "com.x.Foo.bar(I)" {
		t.Fatalf("strip mismatch: %s", got)
	}
	if got := StripReturnDescriptor("com.x.Foo.bar(I)"); got != "com.x.Foo.bar(I)" {
		t.Fatalf("no-return form must stay unchanged: %s", got)
	}
}

func TestGenerateFullJvmKey(t *testing.T) {
	got := GenerateFullJvmKey("com.x.Foo", "bar", []string{"String", "int[]", "java.util.List<String>"}, "boolean")
	want := "com.x.Foo.bar(Ljava/lang/String;[ILjava/util/List;)Z"
	if got != want {
		t.Fatalf("jni key mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func TestAllLookupKeysOrder(t *testing.T) {
	got := AllLookupKeys("com.x.Foo.bar(I)V")
	want := []string{
		"com.x.Foo.bar(I)V",
		"com.x.Foo.bar(I)",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("lookup keys mismatch:\n got: %v\nwant: %v", got, want)
	}
}

func TestAllLookupKeysConstructorAliases(t *testing.T) {
	got := AllLookupKeys("com.x.Foo.<init>(Ljava/lang/String;)V")
	for _, want := range []string{
		"com.x.Foo.<init>(Ljava/lang/String;)V", // 原签名
		"com.x.Foo.<init>(Ljava/lang/String;)",  // 去返回类型
		"com.x.Foo.Foo(Ljava/lang/String;)V",    // 类简单名形态
	} {
		if !containsString(got, want) {
			t.Fatalf("constructor alias missing %q in %v", want, got)
		}
	}

	gotEmpty := AllLookupKeys("com.x.Foo.(Ljava/lang/String;)V")
	for _, want := range []string{
		"com.x.Foo.(Ljava/lang/String;)V",
		"com.x.Foo.<init>(Ljava/lang/String;)V", // 规范化
		"com.x.Foo.Foo(Ljava/lang/String;)V",
	} {
		if !containsString(gotEmpty, want) {
			t.Fatalf("empty-name alias missing %q in %v", want, gotEmpty)
		}
	}
}

func TestAllLookupKeysUnboxBoxedDescriptors(t *testing.T) {
	got := AllLookupKeys("com.x.Foo.flag(Ljava/lang/Boolean;)Ljava/lang/Integer;")
	foundUnboxed := false
	for _, key := range got {
		if key == "com.x.Foo.flag(Z)I" {
			foundUnboxed = true
		}
	}
	if !foundUnboxed {
		t.Fatalf("unboxed variant missing: %v", got)
	}
}

func TestToDollarInnerSignature(t *testing.T) {
	if got := ToDollarInnerSignature("com.x.Outer.Inner.run(I)V"); got != "com.x.Outer$Inner.run(I)V" {
		t.Fatalf("dollar rewrite mismatch: %s", got)
	}
	// 小写段(包名)不改写
	if got := ToDollarInnerSignature("com.x.service.run(I)V"); got != "" {
		t.Fatalf("lowercase segment must not rewrite: %s", got)
	}
	// 只有一段类名时不改写
	if got := ToDollarInnerSignature("Foo.run(I)V"); got != "" {
		t.Fatalf("single class must not rewrite: %s", got)
	}
}

func TestIndexKeysForMethodWithPackageQualification(t *testing.T) {
	method := JavaMethodInfo{
		Name:       "query",
		ParamTypes: []string{"String", "User"},
		ReturnType: "List<User>",
	}
	got := IndexKeysForMethod("com.x.Repo", method, "com.x")
	// 简单名 + 同包补全变体都必须出现(与 Java 一致:简单名盲目补全,含 String)
	plain := GenerateFullJvmKey("com.x.Repo", "query", []string{"String", "User"}, "List<User>")
	if !containsString(got, plain) {
		t.Fatalf("plain key missing: %v", got)
	}
	qualified := GenerateFullJvmKey("com.x.Repo", "query",
		[]string{"com.x.String", "com.x.User"}, "com.x.List<com.x.User>")
	if !containsString(got, qualified) {
		t.Fatalf("package-qualified key missing: %v", got)
	}
	// 去返回类型变体
	if !containsString(got, StripReturnDescriptor(plain)) {
		t.Fatalf("without-return key missing: %v", got)
	}
}

func TestExtractMethodFromSignature(t *testing.T) {
	if got := ExtractMethodFromSignature("com.x.Foo.bar(I)V"); got != "bar" {
		t.Fatalf("method name mismatch: %s", got)
	}
	if got := EffectiveMethodName("com.x.Foo.(I)V"); got != "<init>" {
		t.Fatalf("effective name mismatch: %s", got)
	}
}
