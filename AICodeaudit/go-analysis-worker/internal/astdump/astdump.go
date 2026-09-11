// Package astdump 提供单文件 go/ast 文本导出（worker-v1 ast-dump 契约）。
// 仅解析内联源码，不读磁盘、不跑 go/types、不占用 analysis-runs 槽位。
package astdump

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultMode 当前唯一支持的导出模式（ast.Fprint）。
	DefaultMode = "fprint"

	// MaxSourceBytes 单文件源码输入上限（512 KiB）。
	// ast.Fprint 输出通常为源码的数十倍，输入上限越高越容易把响应与渲染打爆。
	MaxSourceBytes = 512 * 1024

	// MaxOutputBytes astText 输出上限（1 MiB），超出截断并追加标记。
	MaxOutputBytes = 1024 * 1024

	truncatedSuffix = "\n// ... truncated (ast-dump output limit reached)\n"
)

// Request 为 ast-dump 请求体（wire 与 schema/ast-dump-request.schema.json 对齐）。
type Request struct {
	EntryName  string `json:"entryName"`
	SourceText string `json:"sourceText"`
	Mode       string `json:"mode,omitempty"`
}

// Response 为 ast-dump 成功响应体（语法错误同样 200 返回，ParseError=true）。
type Response struct {
	EntryName  string `json:"entryName"`
	Language   string `json:"language"`
	AstText    string `json:"astText"`
	Parser     string `json:"parser"`
	Mode       string `json:"mode"`
	ParseError bool   `json:"parseError"`
	Truncated  bool   `json:"truncated"`
}

// SupportedMode 判断请求 mode 是否受支持（空串视为默认 fprint）。
func SupportedMode(mode string) bool {
	return strings.TrimSpace(mode) == "" || strings.TrimSpace(mode) == DefaultMode
}

// Dump 解析内联源码并导出 ast.Fprint 文本。纯函数：无 IO、无全局状态。
func Dump(request Request) Response {
	mode := strings.TrimSpace(request.Mode)
	if mode == "" {
		mode = DefaultMode
	}
	entryName := strings.TrimSpace(request.EntryName)
	response := Response{
		EntryName: entryName,
		Language:  "go",
		Parser:    "go/parser",
		Mode:      mode,
	}

	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, entryName, request.SourceText, parser.ParseComments)
	if err != nil {
		// 源码语法错误是“成功的 dump 出了失败”：走 200 + 结构化 parseError，
		// 与 Java AST“返回可读文本”的体验一致，避免前端多一层错误分支。
		response.ParseError = true
		response.AstText = "// parse error: " + err.Error()
		return response
	}

	var buffer bytes.Buffer
	if err := ast.Fprint(&buffer, fset, parsed, nil); err != nil {
		response.ParseError = true
		response.AstText = "// parse error: fprint failed: " + err.Error()
		return response
	}
	response.AstText, response.Truncated = truncateOutput(buffer.String())
	return response
}

// truncateOutput 在多字节字符边界上截断，保证 astText 始终是合法 UTF-8。
func truncateOutput(text string) (string, bool) {
	if len(text) <= MaxOutputBytes {
		return text, false
	}
	cut := MaxOutputBytes
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + truncatedSuffix, true
}
