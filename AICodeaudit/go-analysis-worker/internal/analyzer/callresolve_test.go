package analyzer

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"testing"
)

func TestCollectLocalVarTypesNewIsRandOnlyForMathRand(t *testing.T) {
	src := `package p

import (
	"errors"
	"html/template"
	mrand "math/rand"
)

func F() {
	rng := mrand.New(mrand.NewSource(1))
	err := errors.New("x")
	tmpl := template.New("t")
	_, _, _ = rng, err, tmpl
}
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "ctors.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	imports := map[string]string{}
	for _, spec := range file.Imports {
		importPath, _ := strconv.Unquote(spec.Path.Value)
		alias := path.Base(importPath)
		if spec.Name != nil {
			alias = spec.Name.Name
		}
		imports[alias] = importPath
	}
	var decl *ast.FuncDecl
	for _, item := range file.Decls {
		fn, ok := item.(*ast.FuncDecl)
		if ok && fn.Name.Name == "F" {
			decl = fn
			break
		}
	}
	if decl == nil {
		t.Fatal("missing func F")
	}
	fn := &function{
		name:       "F",
		decl:       decl,
		parsedFile: &parsedFile{path: "ctors.go", imports: imports},
	}
	types := collectLocalVarTypes(fset, fn)
	if types["rng"] != "mrand.Rand" {
		t.Fatalf("math/rand.New should infer alias.Rand, got %#v", types)
	}
	if types["err"] != "" {
		t.Fatalf("errors.New must not be typed as Rand, got %#v", types["err"])
	}
	if types["tmpl"] != "" {
		t.Fatalf("template.New must not be typed as Rand, got %#v", types["tmpl"])
	}
}
