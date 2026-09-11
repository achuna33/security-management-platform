package symbolnav

import (
	"strings"
	"testing"
)

const sample = `package repository

import (
	"go_vuln/pkg/crypto"
)

type Vault struct{ key []byte }

func (v *Vault) Unlock(token string) bool {
	return crypto.Decrypt(v.key, token) != nil
}

func Find(id string) *Vault {
	return nil
}
`

// locate 返回 sample 中第 occurrence 次（1 基）出现子串起始处的 0 基字节偏移。
func locate(substr string, occurrence int) int {
	offset := 0
	for i := 0; i < occurrence; i++ {
		idx := strings.Index(sample[offset:], substr)
		if idx < 0 {
			return -1
		}
		offset += idx + len(substr)
	}
	return offset - len(substr)
}

func TestResolveSelectorSel(t *testing.T) {
	response := Resolve(Request{
		EntryName:  "go_vuln/ctf/08_cryptovault/repository.go",
		SourceText: sample,
		Offset:     locate("Decrypt(", 1),
	})
	if !response.Found {
		t.Fatalf("not found: %+v", response)
	}
	if response.Kind != KindSelectorSel {
		t.Fatalf("kind = %s, want selector-sel", response.Kind)
	}
	if response.Name != "Decrypt" || response.Base != "crypto" {
		t.Fatalf("name/base = %s/%s", response.Name, response.Base)
	}
	if response.Package != "repository" {
		t.Fatalf("package = %s", response.Package)
	}
	if response.DeclLine != 0 {
		t.Fatalf("declLine should be 0 for cross-file symbol, got %d", response.DeclLine)
	}
}

func TestResolveFuncDeclName(t *testing.T) {
	response := Resolve(Request{
		EntryName:  "repository.go",
		SourceText: sample,
		Offset:     locate("Unlock(token", 1),
	})
	if !response.Found || response.Kind != KindFuncDecl {
		t.Fatalf("kind resolution failed: %+v", response)
	}
	if response.Name != "Unlock" || response.DeclLine != 9 {
		t.Fatalf("name/declLine = %s/%d, want Unlock/9", response.Name, response.DeclLine)
	}
}

func TestResolvePackageLevelFuncDecl(t *testing.T) {
	response := Resolve(Request{
		EntryName:  "repository.go",
		SourceText: sample,
		Offset:     locate("Find(id", 1),
	})
	if !response.Found || response.Kind != KindFuncDecl || response.Name != "Find" {
		t.Fatalf("func decl resolution failed: %+v", response)
	}
}

func TestResolveQualifier(t *testing.T) {
	response := Resolve(Request{
		EntryName:  "repository.go",
		SourceText: sample,
		Offset:     locate("crypto.", 1),
	})
	if !response.Found || response.Kind != KindQualifier {
		t.Fatalf("kind = %+v, want qualifier", response)
	}
	if response.Name != "crypto" {
		t.Fatalf("name = %s", response.Name)
	}
}

func TestResolveTypeDecl(t *testing.T) {
	response := Resolve(Request{
		EntryName:  "repository.go",
		SourceText: sample,
		Offset:     locate("Vault struct", 1),
	})
	if !response.Found || response.Kind != KindTypeDecl || response.Name != "Vault" {
		t.Fatalf("type decl resolution failed: %+v", response)
	}
	if response.DeclLine != 7 {
		t.Fatalf("declLine = %d, want 7", response.DeclLine)
	}
}

func TestResolveOffsetOutOfBounds(t *testing.T) {
	response := Resolve(Request{EntryName: "a.go", SourceText: sample, Offset: len(sample) + 5})
	if response.Found {
		t.Fatal("out-of-range offset must not be found")
	}
	if response.Message == "" {
		t.Fatal("message should explain the miss")
	}
}

func TestResolveParseErrorIsInBand(t *testing.T) {
	response := Resolve(Request{
		EntryName:  "broken.go",
		SourceText: "package broken\nfunc ( {\n",
		Offset:     20,
	})
	if response.Found {
		t.Fatal("parse error must not resolve")
	}
	if !strings.Contains(response.Message, "parse error") {
		t.Fatalf("message = %q", response.Message)
	}
}

func TestResolvePlainIdent(t *testing.T) {
	// 形参引用 token 是普通标识符（非选择子、非限定部）
	response := Resolve(Request{
		EntryName:  "repository.go",
		SourceText: sample,
		Offset:     locate("token)", 1),
	})
	if !response.Found || response.Kind != KindIdent || response.Name != "token" {
		t.Fatalf("plain ident resolution failed: %+v", response)
	}
}

func TestResolveReceiverVarIsQualifier(t *testing.T) {
	// v.key 中点击 v：v 是选择子 v.key 的限定部
	response := Resolve(Request{
		EntryName:  "repository.go",
		SourceText: sample,
		Offset:     locate("v.key", 1),
	})
	if !response.Found || response.Kind != KindQualifier || response.Name != "v" {
		t.Fatalf("receiver var should resolve as qualifier: %+v", response)
	}
}
