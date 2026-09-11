package astdump

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDumpValidSourceContainsStructures(t *testing.T) {
	response := Dump(Request{
		EntryName:  "internal/service/user.go",
		SourceText: "package service\n\nfunc Foo() int { return 1 }\n",
	})
	if response.ParseError {
		t.Fatalf("unexpected parse error: %s", response.AstText)
	}
	if response.Truncated {
		t.Fatal("small source should not be truncated")
	}
	if response.Language != "go" || response.Parser != "go/parser" || response.Mode != DefaultMode {
		t.Fatalf("unexpected meta: %+v", response)
	}
	for _, want := range []string{"FuncDecl", "Ident", "user.go"} {
		if !strings.Contains(response.AstText, want) {
			t.Fatalf("astText missing %q", want)
		}
	}
}

func TestDumpModeDefaultsToFprint(t *testing.T) {
	response := Dump(Request{EntryName: "a.go", SourceText: "package a\n", Mode: "  "})
	if response.Mode != DefaultMode {
		t.Fatalf("mode = %q, want %q", response.Mode, DefaultMode)
	}
}

func TestDumpParseErrorIsInBand(t *testing.T) {
	response := Dump(Request{
		EntryName:  "broken.go",
		SourceText: "package broken\n\nfunc ( {\n",
	})
	if !response.ParseError {
		t.Fatal("parseError must be true")
	}
	if response.Truncated {
		t.Fatal("parse error text must not be truncated")
	}
	if !strings.HasPrefix(response.AstText, "// parse error:") {
		t.Fatalf("astText = %q", response.AstText)
	}
}

func TestSupportedMode(t *testing.T) {
	for _, mode := range []string{"", "  ", "fprint"} {
		if !SupportedMode(mode) {
			t.Fatalf("mode %q should be supported", mode)
		}
	}
	if SupportedMode("tree") {
		t.Fatal("unknown mode must be rejected")
	}
}

func TestTruncateOutputKeepsUtf8Boundary(t *testing.T) {
	// 中文注释占 3 字节，确保截断点落在多字节字符中间时会回退到边界。
	text := strings.Repeat("// 评估注释\n", MaxOutputBytes/12+16)
	cut, truncated := truncateOutput(text)
	if !truncated {
		t.Fatal("expected truncation")
	}
	if len(cut) > MaxOutputBytes+len(truncatedSuffix) {
		t.Fatalf("cut length %d exceeds cap", len(cut))
	}
	if !utf8.ValidString(cut) {
		t.Fatal("cut must stay valid UTF-8")
	}
}

func TestDumpLargeSourceTruncates(t *testing.T) {
	// 生成足够多声明，使 ast.Fprint 输出确定性超过 MaxOutputBytes，
	// 同时源码本身保持在 MaxSourceBytes 之内。
	var source strings.Builder
	source.WriteString("package big\n\n")
	for i := 0; i < 900; i++ {
		source.WriteString("func Big")
		writeDigits(&source, i)
		source.WriteString("(a int, b string) (int, error) {\n")
		for j := 0; j < 12; j++ {
			source.WriteString("\ta = a + ")
			writeDigits(&source, j)
			source.WriteString("\n\tb = b + \"value\"\n")
		}
		source.WriteString("\treturn a, nil\n}\n\n")
	}
	if source.Len() > MaxSourceBytes {
		t.Fatalf("test source %d bytes exceeds input limit %d", source.Len(), MaxSourceBytes)
	}
	response := Dump(Request{EntryName: "big.go", SourceText: source.String()})
	if response.ParseError {
		t.Fatalf("unexpected parse error: %s", response.AstText)
	}
	if !response.Truncated {
		t.Fatalf("expected truncated output, got %d bytes", len(response.AstText))
	}
	if !strings.HasSuffix(strings.TrimSpace(response.AstText), "// ... truncated (ast-dump output limit reached)") {
		t.Fatalf("astText must end with truncation marker")
	}
}

func writeDigits(builder *strings.Builder, value int) {
	if value == 0 {
		builder.WriteByte('0')
		return
	}
	var digits [16]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	builder.Write(digits[index:])
}
