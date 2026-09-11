package auditcore

import (
	"strings"
	"testing"
)

const sampleJavaSource = `package com.example.service;

import java.util.List;

/**
 * 注释里的 class Fake 不应被识别
 */
public class UserService {

	private final String cfg;

	public UserService(String cfg) {
		this.cfg = cfg;
	}

	public String findByName(String name) {
		return name + cfg;
	}

	public List<String> listAll(int offset, final int limit) {
		if (offset > 0) {
			throw new IllegalArgumentException("no");
		}
		return java.util.Collections.emptyList();
	}

	static class Inner {
		public int compute(int value) {
			return value * 2;
		}
	}
}
`

func TestParseJavaSourceBasics(t *testing.T) {
	parse := ParseJavaSource(sampleJavaSource)
	if parse.PackageName != "com.example.service" {
		t.Fatalf("package mismatch: %s", parse.PackageName)
	}
	if parse.ClassName != "com.example.service.UserService" {
		t.Fatalf("top-level class mismatch: %s", parse.ClassName)
	}

	byName := map[string]JavaMethodInfo{}
	for _, m := range parse.Methods {
		byName[m.Name+"@"+m.OwnerClass] = m
	}

	ctor, ok := byName["<init>@com.example.service.UserService"]
	if !ok {
		t.Fatalf("constructor missing: %+v", parse.Methods)
	}
	if len(ctor.ParamTypes) != 1 || ctor.ParamTypes[0] != "String" {
		t.Fatalf("constructor params mismatch: %v", ctor.ParamTypes)
	}
	if !strings.Contains(ctor.Block, "this.cfg = cfg;") || !strings.HasPrefix(ctor.Block, "public") {
		t.Fatalf("constructor block malformed:\n%s", ctor.Block)
	}

	find, ok := byName["findByName@com.example.service.UserService"]
	if !ok {
		t.Fatalf("findByName missing: %+v", parse.Methods)
	}
	if find.ReturnType != "String" {
		t.Fatalf("return type mismatch: %q", find.ReturnType)
	}

	list, ok := byName["listAll@com.example.service.UserService"]
	if !ok {
		t.Fatalf("listAll missing: %+v", parse.Methods)
	}
	if list.ReturnType != "List<String>" {
		t.Fatalf("generic return type mismatch: %q", list.ReturnType)
	}
	if !reflectStrings(list.ParamTypes, []string{"int", "int"}) {
		t.Fatalf("params (含 final 剥除) mismatch: %v", list.ParamTypes)
	}
	if !strings.Contains(list.Block, "throw new IllegalArgumentException") {
		t.Fatalf("listAll block malformed:\n%s", list.Block)
	}

	inner, ok := byName["compute@com.example.service.UserService$Inner"]
	if !ok {
		t.Fatalf("inner-class method missing: %+v", parse.Methods)
	}
	if inner.ReturnType != "int" {
		t.Fatalf("inner return type mismatch: %q", inner.ReturnType)
	}
}

func reflectStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestParseJavaSourceIgnoresJavadocAndCalls(t *testing.T) {
	parse := ParseJavaSource(sampleJavaSource)
	for _, m := range parse.Methods {
		if strings.Contains(m.Name, "Fake") {
			t.Fatalf("javadoc class leaked into methods: %+v", m)
		}
		if m.Name == "emptyList" || m.Name == "IllegalArgumentException" {
			t.Fatalf("call expression leaked into methods: %+v", m)
		}
	}
	if len(parse.Methods) != 4 { // ctor + findByName + listAll + compute
		t.Fatalf("unexpected method count %d: %+v", len(parse.Methods), parse.Methods)
	}
}

func TestParseJavaSourceMasksStringsAndComments(t *testing.T) {
	source := `package com.x;
public class Odd {
	public String tricky() {
		String s = "} not a brace {";
		/* 注释 } 也不算 */
		return s; // 尾注 }
	}
}`
	parse := ParseJavaSource(source)
	if len(parse.Methods) != 1 {
		t.Fatalf("expected exactly one method, got %+v", parse.Methods)
	}
	block := parse.Methods[0].Block
	if !strings.Contains(block, "not a brace") {
		t.Fatalf("string content must survive in block text:\n%s", block)
	}
	if !strings.HasSuffix(block, "}") {
		t.Fatalf("block must end at real closing brace:\n%s", block)
	}
}

func TestParseJavaSourceAnnotationsAndVarargs(t *testing.T) {
	source := `package com.x;
import org.springframework.web.bind.annotation.*;
public class Api {
	@GetMapping("/detail")
	@ResponseBody
	public String detail(@RequestParam(name = "id") Long id, String... parts) {
		return "ok";
	}
}`
	parse := ParseJavaSource(source)
	if len(parse.Methods) != 1 {
		t.Fatalf("expected one method, got %+v", parse.Methods)
	}
	method := parse.Methods[0]
	if method.Name != "detail" || method.ReturnType != "String" {
		t.Fatalf("method header mismatch: %+v", method)
	}
	if len(method.ParamTypes) != 2 || method.ParamTypes[0] != "Long" {
		t.Fatalf("annotated param type mismatch: %v", method.ParamTypes)
	}
	if !strings.Contains(method.Block, "@GetMapping") {
		t.Fatalf("block should start at annotations:\n%s", method.Block)
	}
}
