package analyzer

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"com.codeaudit/go-analysis-worker/internal/model"
)

func TestSQLResourceFactsUseActualDatabaseSQLDeclarationsAndKeepPartial(t *testing.T) {
	base := "package orders\nimport (\"database/sql\";\"context\")\ntype Store struct { DB *sql.DB }\nfunc (store *Store) Read(id int) { store.DB.QueryRow(\"SELECT id FROM orders WHERE id=?\",id) }\nfunc (store *Store) Write(id int) { store.DB.ExecContext(context.Background(),\"UPDATE orders SET id=? WHERE id=?\",id,id) }\n"
	variants := map[string]string{
		"":                  base,
		"alias":             strings.ReplaceAll(strings.ReplaceAll(base, "\"database/sql\"", "database \"database/sql\""), "*sql.DB", "*database.DB"),
		"tx":                strings.ReplaceAll(base, "*sql.DB", "*sql.Tx"),
		"coordinates":       strings.ReplaceAll(strings.ReplaceAll(base, "store.DB.QueryRow", "label:=\"中文😀\";_=label;store.DB.QueryRow"), "\n", "\r\n"),
		"dynamic":           strings.ReplaceAll(base, "\"SELECT id FROM orders WHERE id=?\"", "query"),
		"concatenated":      strings.ReplaceAll(base, "\"SELECT id FROM orders WHERE id=?\"", "\"SELECT id FROM \"+table"),
		"wrong-import":      strings.ReplaceAll(base, "\"database/sql\"", "\"example/sql\""),
		"receiver-write":    strings.ReplaceAll(base, "store.DB.QueryRow", "store.DB=other; store.DB.QueryRow"),
		"receiver-shadow":   strings.ReplaceAll(base, "store.DB.QueryRow", "store:=other; store.DB.QueryRow"),
		"multitable":        strings.ReplaceAll(base, "SELECT id FROM orders WHERE id=?", "SELECT id FROM orders JOIN accounts ON orders.id=accounts.id"),
		"subquery":          strings.ReplaceAll(base, "SELECT id FROM orders WHERE id=?", "SELECT id FROM orders WHERE id IN (SELECT id FROM accounts)"),
		"multi-statement":   strings.ReplaceAll(base, "SELECT id FROM orders WHERE id=?", "SELECT id FROM orders; DELETE FROM accounts"),
		"field-isolation":   strings.ReplaceAll(strings.ReplaceAll(base, "DB *sql.DB", "DB *sql.DB; Other *sql.DB"), "store.DB.ExecContext", "store.Other.ExecContext"),
		"multi-name-fields": strings.ReplaceAll(strings.ReplaceAll(base, "DB *sql.DB", "DB, Other *sql.DB"), "store.DB.ExecContext", "store.Other.ExecContext"),
		"delete":            strings.ReplaceAll(base, "UPDATE orders SET id=? WHERE id=?", "DELETE FROM orders WHERE id=?"),
		"insert":            strings.ReplaceAll(base, "UPDATE orders SET id=? WHERE id=?", "INSERT INTO orders(id) VALUES (?)"),
		"query":             strings.ReplaceAll(base, "store.DB.QueryRow", "store.DB.Query"),
		"exec":              strings.ReplaceAll(base, "store.DB.QueryRow", "store.DB.Exec"),
		"query-context":     strings.ReplaceAll(base, "store.DB.QueryRow(", "store.DB.QueryContext(context.Background(),"),
		"row-context":       strings.ReplaceAll(base, "store.DB.QueryRow(", "store.DB.QueryRowContext(context.Background(),"),
		"different-table":   strings.ReplaceAll(base, "UPDATE orders SET", "UPDATE other_orders SET"),
		"long-table":        strings.ReplaceAll(base, "SELECT id FROM orders WHERE", "SELECT id FROM "+strings.Repeat("a", 257)+" WHERE"),
		"long-method":       strings.ReplaceAll(base, " Read(", " "+strings.Repeat("a", 257)+"("),
		"cross-file":        strings.ReplaceAll(base, "type Store struct { DB *sql.DB }\n", ""),
		"downstream":        strings.ReplaceAll(base, "\"context\"", "\"context\";\"net/http\"") + "func (store *Store) ReadEntry(writer http.ResponseWriter, request *http.Request) { store.ReadMiddle(1) }\nfunc (store *Store) WriteEntry(writer http.ResponseWriter, request *http.Request) { store.Write(1) }\nfunc (store *Store) ReadMiddle(id int) { store.Read(id) }\n",
		"many-operations":   strings.Replace(base, "store.DB.QueryRow(\"SELECT id FROM orders WHERE id=?\",id)", strings.Repeat("\nstore.DB.QueryRow(\"SELECT id FROM orders WHERE id=?\",id);", 200)+"\n", 1),
	}
	for variant, source := range variants {
		t.Run(variant, func(t *testing.T) {
			root := t.TempDir()
			archivePath := filepath.Join(root, "source.zip")
			file, err := os.Create(archivePath)
			if err != nil {
				t.Fatal(err)
			}
			archive := zip.NewWriter(file)
			files := map[string]string{"go.mod": "module example/orders\ngo 1.22\n", "orders.go": source}
			if variant == "cross-file" {
				files["store.go"] = "package orders\nimport \"database/sql\"\ntype Store struct { DB *sql.DB }\n"
			}
			names := make([]string, 0, len(files))
			for name := range files {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				content := files[name]
				entry, err := archive.Create(name)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = entry.Write([]byte(content)); err != nil {
					t.Fatal(err)
				}
			}
			if err := archive.Close(); err != nil {
				t.Fatal(err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			result, err := New().Analyze(context.Background(), model.AnalysisRequest{AnalysisRunID: "sql-resource-fixture", Engine: "GO_DEEP", ArtifactPath: archivePath, Language: "go", Profile: "DEEP"})
			if err != nil {
				t.Fatal(err)
			}
			facts := result.BusinessRelationFacts
			if facts["schemaVersion"] != "go-sql-resource-facts/1" || facts["adapterVersion"] != sqlResourceAdapter || facts["completeness"] != "PARTIAL" {
				t.Fatalf("unexpected contract: %#v", facts)
			}
			operations := facts["operations"].([]map[string]any)
			resources := facts["resources"].([]map[string]any)
			expected := 2
			if variant == "many-operations" {
				expected = 201
			}
			if variant == "wrong-import" {
				expected = 0
			}
			if strings.Contains(variant, "receiver-") || strings.HasPrefix(variant, "long-") || variant == "dynamic" || variant == "concatenated" || variant == "multitable" || variant == "subquery" || variant == "multi-statement" {
				expected = 1
			}
			if len(operations) != expected {
				t.Fatalf("operations=%d expected=%d debts=%v", len(operations), expected, facts["discoveryDebts"])
			}
			if len(operations) == 2 && variant != "field-isolation" && variant != "multi-name-fields" && variant != "different-table" && len(resources) != 1 {
				t.Fatalf("shared field not grouped: %#v", resources)
			}
			if (variant == "field-isolation" || variant == "multi-name-fields" || variant == "different-table") && len(resources) != 2 {
				t.Fatalf("different fields merged: %#v", resources)
			}
			for _, operation := range operations {
				anchor := operation["source"].(map[string]any)
				selected := source[anchor["byteStart"].(int):anchor["byteEndExclusive"].(int)]
				if !strings.HasPrefix(selected, "store.") {
					t.Fatalf("bad source anchor %q", selected)
				}
				if operation["relationship"] != "WORKER_REPORTED_SQL_RESOURCE_CANDIDATE" {
					t.Fatal(operation)
				}
			}
			if output := os.Getenv("AUTHZ_GO_SQL_FIXTURE_DIR"); output != "" {
				target := filepath.Join(output, variant)
				if err := os.MkdirAll(target, 0755); err != nil {
					t.Fatal(err)
				}
				bytes, err := os.ReadFile(archivePath)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(target, "source.zip"), bytes, 0644); err != nil {
					t.Fatal(err)
				}
				bytes, err = json.MarshalIndent(result, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(target, "worker-result.json"), bytes, 0644); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestSQLResourceExtractionWorkLimitAndCancellationKeepExplicitDebt(t *testing.T) {
	text := "package orders\nimport \"database/sql\"\ntype Store struct { DB *sql.DB }\nfunc (store *Store) Read() { store.DB.Query(\"SELECT id FROM orders\"); store.DB.Query(\"SELECT id FROM orders\") }\n"
	state := &analysisState{fset: token.NewFileSet()}
	parsed, err := parser.ParseFile(state.fset, "orders.go", text, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := &parsedFile{path: "orders.go", data: []byte(text), sourceSha256: fmt.Sprintf("%x", sha256.Sum256([]byte(text))), ast: parsed, imports: map[string]string{"sql": "database/sql"}, packageName: "orders"}
	for _, declaration := range parsed.Decls {
		if method, ok := declaration.(*ast.FuncDecl); ok {
			state.functions = append(state.functions, &function{decl: method, parsedFile: file, name: "Read", id: "go:orders#Read", receiverVar: "store", startLine: 4})
		}
	}
	for _, work := range []int{0, 1, 15, 10000} {
		facts := state.sqlResourceFactsWithBudget(context.Background(), []*parsedFile{file}, work)
		if work == 10000 {
			if len(facts["operations"].([]map[string]any)) != 2 {
				t.Fatalf("normal budget lost operations: %v", facts)
			}
		} else if !strings.Contains(fmt.Sprint(facts["discoveryDebts"]), "SQL_EXTRACTION_WORK_LIMIT") {
			t.Fatalf("missing work-limit debt for %d: %v", work, facts)
		}
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	facts := state.sqlResourceFactsWithBudget(cancelled, []*parsedFile{file}, 10000)
	if len(facts["operations"].([]map[string]any)) != 0 || !strings.Contains(fmt.Sprint(facts["discoveryDebts"]), "SQL_CONTEXT_CANCELLED") {
		t.Fatalf("cancellation lost: %v", facts)
	}
}
