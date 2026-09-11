// Package symbolnav 提供单文件内「偏移 → 标识符」解析（worker-v1 symbol-at 契约）。
// 仅做语法级解析（go/parser，无 go/types）：定位点击处标识符、识别选择子上下文
// （pkg.Fn / recv.Method）与本文件内的声明行，跨文件消歧由 Server 侧结合 Neo4j 图完成。
package symbolnav

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
)

const (
	KindFuncDecl    = "func-decl"    // 命中本文件函数声明的 Name
	KindTypeDecl    = "type-decl"    // 命中本文件类型声明的 Name
	KindSelectorSel = "selector-sel" // 命中选择子的 Sel（pkg.Fn / recv.Method 的右部）
	KindQualifier   = "qualifier"    // 命中选择子的限定部（pkg 别名或接收者变量名）
	KindIdent       = "ident"        // 普通标识符（调用、引用等）
	KindNotFound    = "not-found"    // 偏移处无标识符
)

// Request 为 symbol-at 请求体（wire 与 schema/symbol-at-request.schema.json 对齐）。
type Request struct {
	EntryName  string `json:"entryName"`
	SourceText string `json:"sourceText"`
	Offset     int    `json:"offset"`
}

// Response 为 symbol-at 成功响应体（语法错误同样 200，Found=false + Message）。
type Response struct {
	EntryName string `json:"entryName"`
	Language  string `json:"language"`
	Found     bool   `json:"found"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Base      string `json:"base,omitempty"` // 选择子限定部文本（仅 selector-sel）
	Package   string `json:"package"`        // 本文件 package 名
	DeclLine  int    `json:"declLine"`       // 本文件内声明行（0 = 非本文件声明命中）
	Message   string `json:"message,omitempty"`
}

// MaxSourceBytes 与 astdump 一致：单文件源码上限 512 KiB。
const MaxSourceBytes = 512 * 1024

// Resolve 定位 offset（源码 UTF-8 字节偏移，0 基）处的标识符并给出跳转线索。纯函数。
func Resolve(request Request) Response {
	response := Response{
		EntryName: strings.TrimSpace(request.EntryName),
		Language:  "go",
		Kind:      KindNotFound,
	}
	if request.Offset < 0 || request.Offset >= len(request.SourceText) {
		response.Message = "offset 超出源码范围"
		return response
	}

	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, response.EntryName, request.SourceText, 0)
	if err != nil {
		// 语法错误按“未命中”带内返回（与 ast-dump 的 parseError 语义一致，不 500）
		response.Message = "parse error: " + err.Error()
		return response
	}
	if parsed.Name != nil {
		response.Package = parsed.Name.Name
	}

	target, parent := identAt(fset, parsed, request.Offset)
	if target == nil {
		response.Message = "偏移处不是标识符"
		return response
	}
	response.Found = true
	response.Name = target.Name

	switch node := parent.(type) {
	case *ast.FuncDecl:
		response.Kind = KindFuncDecl
		response.DeclLine = fset.Position(node.Pos()).Line
	case *ast.TypeSpec:
		response.Kind = KindTypeDecl
		response.DeclLine = fset.Position(node.Pos()).Line
	case *ast.SelectorExpr:
		if target == node.Sel {
			response.Kind = KindSelectorSel
			response.Base = qualifierText(node.X)
		} else {
			// 命中的是限定部本身（pkg 别名 / 接收者变量名）
			response.Kind = KindQualifier
		}
	default:
		response.Kind = KindIdent
	}
	return response
}

// identAt 用「祖先栈」版 Inspect 找包含 offset 的最内层 Ident 及其直接父节点。
func identAt(fset *token.FileSet, file *ast.File, offset int) (*ast.Ident, ast.Node) {
	tokFile := fset.File(file.Pos())
	if tokFile == nil {
		return nil, nil
	}
	base := int(tokFile.Base())
	var target *ast.Ident
	var parent ast.Node
	var stack []ast.Node
	ast.Inspect(file, func(node ast.Node) bool {
		if node == nil {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			return true
		}
		if id, ok := node.(*ast.Ident); ok {
			start := int(id.Pos()) - base
			if start <= offset && offset < start+len(id.Name) {
				target = id
				if len(stack) > 0 {
					parent = stack[len(stack)-1]
				}
			}
		}
		stack = append(stack, node)
		return true
	})
	return target, parent
}

// qualifierText 提取选择子限定部文本：Ident 链取最右段，复杂表达式退化为 "?"。
func qualifierText(expr ast.Expr) string {
	switch value := expr.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.SelectorExpr:
		return qualifierText(value.Sel)
	default:
		return "?"
	}
}
