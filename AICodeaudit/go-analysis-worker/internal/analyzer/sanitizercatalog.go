package analyzer

import (
	_ "embed"
	"encoding/json"
	"go/ast"
	"os"
	"sort"
	"strings"

	"com.codeaudit/go-analysis-worker/internal/model"
)

//go:embed catalog/go-sanitizer-catalog.json
var embeddedSanitizerCatalog []byte

const sanitizerCatalogEnv = "GO_ANALYSIS_WORKER_SANITIZER_CATALOG"

// builtinSanitizerQualifiedNames 内置净化白名单（GO-013：包限定名精确匹配，
// 仅 import 限定的标准库调用命中；自定义同名方法不再被误认为净化）：
//   - 编码/转义：regexp.QuoteMeta、net/url.PathEscape/QueryEscape/QueryUnescape、
//     html.EscapeString、text/template.HTMLEscapeString/JSEscapeString 等
//   - 数值强转（类型改变即脱离字符串污点）：strconv.Atoi/ParseInt/ParseUint/ParseFloat/ParseBool
//
// 刻意不收 text/template 渲染系列（上下文相关，不默认安全）。
var builtinSanitizerQualifiedNames = []string{
	"regexp.QuoteMeta",
	"net/url.PathEscape", "net/url.QueryEscape", "net/url.QueryUnescape",
	"html.EscapeString",
	"text/template.HTMLEscapeString", "text/template.JSEscapeString", "text/template.HTMLEscaper",
	"strconv.Atoi", "strconv.ParseInt", "strconv.ParseUint", "strconv.ParseFloat", "strconv.ParseBool",
}

// sanitizerCatalog Go 版净化目录：内置包限定白名单 + 目录 additional/excluded 调整，
// 支持环境变量外部覆盖。additional 允许两种形态：
//   - 包限定名（`strconv.Atoi`、`myutil.Clean`）——按导入解析，别名安全；
//   - 简单名（`Clean`）——操作员显式配置的宽松条目，任意接收者命中。
type sanitizerCatalog struct {
	Additional []string `json:"additional"`
	Excluded   []string `json:"excluded"`
	qualified  map[string]bool
	simple     map[string]bool
}

func loadSanitizerCatalog() (*sanitizerCatalog, []model.AnalysisWarning) {
	if override := strings.TrimSpace(os.Getenv(sanitizerCatalogEnv)); override != "" {
		data, err := os.ReadFile(override)
		if err == nil {
			if catalog, parseErr := parseSanitizerCatalog(data); parseErr == nil {
				return catalog, nil
			} else {
				return newSanitizerCatalog(nil, nil), []model.AnalysisWarning{warning(
					"GO_SANITIZER_CATALOG_INVALID",
					"sanitizer catalog override is invalid, falling back to builtin whitelist: "+parseErr.Error(),
					"RULE_PACK", "WARNING")}
			}
		}
		return newSanitizerCatalog(nil, nil), []model.AnalysisWarning{warning(
			"GO_SANITIZER_CATALOG_INVALID",
			"sanitizer catalog override unreadable, falling back to builtin whitelist: "+err.Error(),
			"RULE_PACK", "WARNING")}
	}
	catalog, err := parseSanitizerCatalog(embeddedSanitizerCatalog)
	if err != nil {
		return newSanitizerCatalog(nil, nil), nil
	}
	return catalog, nil
}

func parseSanitizerCatalog(data []byte) (*sanitizerCatalog, error) {
	var raw sanitizerCatalog
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	return newSanitizerCatalog(raw.Additional, raw.Excluded), nil
}

func newSanitizerCatalog(additional, excluded []string) *sanitizerCatalog {
	catalog := &sanitizerCatalog{
		Additional: additional,
		Excluded:   excluded,
		qualified:  make(map[string]bool),
		simple:     make(map[string]bool),
	}
	for _, name := range builtinSanitizerQualifiedNames {
		catalog.qualified[name] = true
	}
	excludedSet := make(map[string]bool)
	for _, name := range excluded {
		excludedSet[strings.TrimSpace(name)] = true
	}
	for _, name := range additional {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" || excludedSet[trimmed] {
			continue
		}
		if strings.Contains(trimmed, ".") {
			catalog.qualified[trimmed] = true
		} else {
			catalog.simple[trimmed] = true
		}
	}
	for name := range excludedSet {
		delete(catalog.qualified, name)
		delete(catalog.simple, name)
	}
	return catalog
}

// match 命中的净化标识（GO-013）：
//   - 内置/目录包限定名：调用必须为 import 限定形态且导入路径一致（别名安全）；
//   - 目录简单名：操作员显式配置，任意选择器/裸函数命中；
//   - 返回 label 形如 "strconv.Atoi"（限定）或 "simple:Clean"（简单名）。
func (c *sanitizerCatalog) match(caller *function, call *ast.CallExpr) string {
	if c == nil || call == nil || caller == nil {
		return ""
	}
	qualified, simple := "", ""
	switch fun := unwrapCallFun(call).(type) {
	case *ast.Ident:
		simple = fun.Name
	case *ast.SelectorExpr:
		simple = fun.Sel.Name
		if receiver, ok := fun.X.(*ast.Ident); ok {
			if imported, isImport := caller.parsedFile.imports[receiver.Name]; isImport {
				qualified = imported + "." + fun.Sel.Name
			}
		}
	}
	if qualified != "" && c.qualified[qualified] {
		return qualified
	}
	if simple != "" && c.simple[simple] {
		return "simple:" + simple
	}
	return ""
}

// sortedSanitizerLabels 调试/测试辅助：目录内全部条目的稳定排序。
func (c *sanitizerCatalog) sortedSanitizerLabels() []string {
	labels := make([]string, 0, len(c.qualified)+len(c.simple))
	for name := range c.qualified {
		labels = append(labels, name)
	}
	for name := range c.simple {
		labels = append(labels, "simple:"+name)
	}
	sort.Strings(labels)
	return labels
}
