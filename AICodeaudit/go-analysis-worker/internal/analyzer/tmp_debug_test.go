package analyzer

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// TestTmpInformationLeakUnit 单元级调试 informationLeakCall。验证后删除。
func TestTmpInformationLeakUnit(t *testing.T) {
	src := `package x

import (
	"fmt"
	"net/http"
)

func handler(w http.ResponseWriter, r *http.Request) {
	err := doSomething()
	http.Error(w, fmt.Sprintf("Query failed: %v\nSQL: SELECT x FROM users", err), http.StatusInternalServerError)
}
`
	fset := token.NewFileSet()
	file, parseErr := parser.ParseFile(fset, "main.go", src, 0)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	var funcDecl *ast.FuncDecl
	for _, decl := range file.Decls {
		if fd, ok := decl.(*ast.FuncDecl); ok {
			funcDecl = fd
		}
	}
	if funcDecl == nil {
		t.Fatal("no func decl")
	}
	state := &analysisState{fset: fset}
	fn := &function{
		name:       funcDecl.Name.Name,
		file:       "main.go",
		decl:       funcDecl,
		parsedFile: &parsedFile{path: "main.go", imports: map[string]string{"http": "net/http", "fmt": "fmt"}},
	}
	ast.Inspect(funcDecl.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		text := strings.ToLower(strings.ReplaceAll(formatNode(fset, call), " ", ""))
		qualified, _ := state.qualifiedCallName(fn, call)
		matched, identity := state.informationLeakCall(fn, call, qualified)
		t.Logf("call=%q\n  qualified=%q matched=%v identity=%q", text, qualified, matched, identity)
		return true
	})
}
