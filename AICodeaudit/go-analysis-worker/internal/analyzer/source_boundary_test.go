package analyzer

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"com.codeaudit/go-analysis-worker/internal/model"
)

func TestSourceMethodBoundaryUsesExactUnicodeByteOffsets(t *testing.T) {
	root := t.TempDir()
	source := "package orders\r\n// 中文😀\r\nfunc Load() string { return \"订单😀\" }; var suffix = 2\r\n"
	writeGoFile(t, root, "orders.go", source)
	result, err := New().Analyze(context.Background(), model.AnalysisRequest{
		AnalysisRunID: "boundary-test", Engine: "GO_DEEP", ArtifactPath: root, Language: "go",
	})
	if err != nil {
		t.Fatal(err)
	}
	matched := false
	for _, node := range result.CallGraph["nodes"].([]model.GraphNode) {
		if node.Name != "Load" {
			continue
		}
		matched = true
		boundary := node.SourceBoundary
		if boundary == nil || boundary.ContractVersion != 2 || boundary.Parser != "go/parser" || boundary.ParserVersion == "" {
			t.Fatalf("missing parsed boundary: %#v", boundary)
		}
		if boundary.SourceSha256 != fmt.Sprintf("%x", sha256.Sum256([]byte(source))) {
			t.Fatalf("source digest mismatch: %#v", boundary)
		}
		selected := source[boundary.ByteStart:boundary.ByteEndExclusive]
		if selected != "func Load() string { return \"订单😀\" }" || strings.Contains(selected, "suffix") {
			t.Fatalf("unexpected selected bytes: %q", selected)
		}
	}
	if !matched {
		t.Fatal("Load node absent")
	}
}

func TestSourceMethodBoundaryMissingOnParseFailure(t *testing.T) {
	root := t.TempDir()
	writeGoFile(t, root, "orders.go", "package orders\nfunc Load() { return")
	result, err := New().Analyze(context.Background(), model.AnalysisRequest{
		AnalysisRunID: "boundary-failed", Engine: "GO_DEEP", ArtifactPath: root, Language: "go",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, node := range result.CallGraph["nodes"].([]model.GraphNode) {
		if node.SourceBoundary != nil {
			t.Fatalf("failed parse must not emit method proof: %#v", node)
		}
	}
}
