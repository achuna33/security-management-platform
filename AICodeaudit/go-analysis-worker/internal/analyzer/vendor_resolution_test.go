package analyzer

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"testing"

	"com.codeaudit/go-analysis-worker/internal/model"
)

// vendor 导入解析：依赖拉取器（go mod vendor）产物随制品 zip 提交后，
// vendored 包必须以导入路径为键入索引，业务代码的 import 调用才可建边（否则整跳 unresolved 断链）。

func TestVendoredImportPathSegments(t *testing.T) {
	cases := map[string]string{
		"vendor/example.com/lib/util.go":            "example.com/lib",
		"vendor/example.com/lib/deep/helper.go":     "example.com/lib/deep",
		"app/vendor/example.com/lib/util.go":        "example.com/lib",
		"main.go":                                   "",
		"myvendor/example.com/lib/util.go":          "",
		"vendor/onlyonefile.go":                     "",
		"vendor/modules.txt":                        "",
		"vendor/example.com/lib/go.mod":             "example.com/lib",
	}
	for input, expected := range cases {
		if got := vendoredImportPath(input); got != expected {
			t.Fatalf("vendoredImportPath(%q) = %q, want %q", input, got, expected)
		}
	}
}

func TestVendoredPackageCallResolvesAcrossVendorBoundary(t *testing.T) {
	root := t.TempDir()
	zipPath := filepath.Join(root, "vendored.zip")
	file, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	entries := []struct {
		name    string
		content string
	}{
		{"go.mod", "module example.com/app\n\ngo 1.22\n\nrequire example.com/lib v1.0.0\n"},
		{"main.go", "package app\n\nimport \"example.com/lib\"\n\nfunc Main(s string) {\n\tlib.Use(s)\n}\n"},
		{"vendor/example.com/lib/lib.go", "package lib\n\nimport \"os/exec\"\n\nfunc Use(s string) {\n\texec.Command(s)\n}\n"},
		{"vendor/modules.txt", "# example.com/lib v1.0.0\n## explicit; go 1.22\nexample.com/lib\n"},
	}
	for _, entry := range entries {
		writerEntry, err := writer.Create(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writerEntry.Write([]byte(entry.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	result, err := New().Analyze(context.Background(), model.AnalysisRequest{
		AnalysisRunID: "vendor-run", Engine: "GO_DEEP", ArtifactPath: zipPath, Language: "go",
	})
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}

	edges, ok := result.CallGraph["edges"].([]model.GraphEdge)
	if !ok {
		t.Fatalf("unexpected call graph edges type: %#v", result.CallGraph["edges"])
	}
	resolved := false
	for _, edge := range edges {
		if edge.CalleeID == "go:example.com/lib#Usefunc(s string)" {
			resolved = true
		}
	}
	if !resolved {
		t.Fatalf("Main→lib.Use should resolve to vendored function, edges: %#v", edges)
	}
}

// 缺陷7回归：目录模式与 zip 口径一致——vendor 目录不再被目录扫描跳过，
// vendored 依赖的源码参与分析，跨包调用按导入路径解析建边。
func TestVendoredPackageCallResolvesInDirectoryMode(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"go.mod":                        "module example.com/app\n\ngo 1.22\n\nrequire example.com/lib v1.0.0\n",
		"main.go":                       "package app\n\nimport \"example.com/lib\"\n\nfunc Main(s string) {\n\tlib.Use(s)\n}\n",
		"vendor/example.com/lib/lib.go": "package lib\n\nimport \"os/exec\"\n\nfunc Use(s string) {\n\texec.Command(s)\n}\n",
		"vendor/modules.txt":            "# example.com/lib v1.0.0\n## explicit; go 1.22\nexample.com/lib\n",
	}
	for name, content := range files {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	result, err := New().Analyze(context.Background(), model.AnalysisRequest{
		AnalysisRunID: "vendor-dir-run", Engine: "GO_DEEP", ArtifactPath: root, Language: "go",
	})
	if err != nil {
		t.Fatalf("Analyze() error = %v", err)
	}

	edges, ok := result.CallGraph["edges"].([]model.GraphEdge)
	if !ok {
		t.Fatalf("unexpected call graph edges type: %#v", result.CallGraph["edges"])
	}
	resolved := false
	for _, edge := range edges {
		if edge.CalleeID == "go:example.com/lib#Usefunc(s string)" {
			resolved = true
		}
	}
	if !resolved {
		t.Fatalf("directory mode must keep vendor and resolve the vendored callee, edges: %#v", edges)
	}
}
