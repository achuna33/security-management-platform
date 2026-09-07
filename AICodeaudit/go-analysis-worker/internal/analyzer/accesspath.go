package analyzer

import (
	"go/ast"
	"go/token"
	"sort"
	"strconv"
	"strings"
)

// 污点状态 v3（GO-005/006/007）：
//   - 键从裸标识符升级为 access path（`req.UserID`、`values["sql"]`、`arr[*]`），
//     字段/容器元素拥有独立污点状态；
//   - 每个 access path 持有 origin 集合（chainDedupKey 去重），同一变量/参数
//     可同时承载多条来源链，不再只保留第一条；
//   - 分支/循环通过 copy + join 合流：单侧出现的 origin 标记 possible（may-taint），
//     消除跨分支覆盖与遍历顺序依赖。
type taintState map[string]map[string]sourceOrigin

func newOriginSet() map[string]sourceOrigin {
	return make(map[string]sourceOrigin)
}

// set 强写入：整组替换某 access path 的 origin 集合。
func (state taintState) set(path string, origins map[string]sourceOrigin) {
	if len(origins) == 0 {
		state.kill(path)
		return
	}
	state[path] = origins
}

// add 追加 origin（保持既有集合）。
func (state taintState) add(path string, origin sourceOrigin) {
	key := chainDedupKey(origin)
	if state[path] == nil {
		state[path] = newOriginSet()
	}
	state[path][key] = origin
}

// kill 强杀：删除精确 path 及其全部子路径（`req` 杀掉 `req.UserID`、`values["k"]`）。
func (state taintState) kill(path string) {
	delete(state, path)
	prefixField := path + "."
	prefixIndex := path + "["
	for existing := range state {
		if strings.HasPrefix(existing, prefixField) || strings.HasPrefix(existing, prefixIndex) {
			delete(state, existing)
		}
	}
}

// read 读取语义（弱读，GO-005）：
//   - 精确命中 → 直接返回；
//   - 整对象（`req`/`values`）污染时，任意子路径读命中整对象 origin（AST 级已知过度污染）；
//   - 未知索引读（`values[k]` → `values[*]`）而任一同容器元素污染 → 弱命中，
//     origin 标记 possible + CONTAINER_UNKNOWN_INDEX（弱污染策略记录面）。
func (state taintState) read(path string) map[string]sourceOrigin {
	if origins := state[path]; len(origins) > 0 {
		return origins
	}
	base, _ := splitAccessBase(path)
	if base != path {
		if origins, ok := state[base]; ok {
			return origins
		}
	}
	if !strings.HasSuffix(path, "[*]") {
		return nil
	}
	prefix := base + "["
	var collected map[string]sourceOrigin
	for _, existing := range state.sortedPaths() {
		if !strings.HasPrefix(existing, prefix) {
			continue
		}
		for key, origin := range state[existing] {
			if collected == nil {
				collected = newOriginSet()
			}
			origin.possible = true
			origin.bindingCauses = appendCause(origin.bindingCauses, causeContainerUnknownIndex)
			collected[key] = origin
		}
	}
	return collected
}

// sortedPaths 稳定迭代顺序（结果确定性依赖）。
func (state taintState) sortedPaths() []string {
	paths := make([]string, 0, len(state))
	for path := range state {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

// sortedOriginKeys 某 path 下 origin 的稳定顺序。
func sortedOriginKeys(origins map[string]sourceOrigin) []string {
	keys := make([]string, 0, len(origins))
	for key := range origins {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// copyState 深拷贝（分支快照用）。
func copyState(state taintState) taintState {
	copied := make(taintState, len(state))
	for path, origins := range state {
		set := newOriginSet()
		for key, origin := range origins {
			set[key] = origin
		}
		copied[path] = set
	}
	return copied
}

// joinStates 分支合流（GO-006）：逐 access path 取并集；
// 仅单侧出现的 origin 标记 possible + 断因（may-taint），双侧一致保持原判定。
// 杀语义在合流处天然还原：分支内的强杀只影响该分支副本，另一侧状态合流时回归，
// 内层块对同名变量的遮蔽赋值不会泄漏到外层。
func joinStates(left, right taintState, cause string) taintState {
	joined := make(taintState)
	for _, state := range []taintState{left, right} {
		for path, origins := range state {
			if joined[path] == nil {
				joined[path] = newOriginSet()
			}
			for key, origin := range origins {
				joined[path][key] = origin
			}
		}
	}
	for path, origins := range joined {
		if left[path] != nil && right[path] != nil {
			continue
		}
		for key, origin := range origins {
			origin.possible = true
			origin.bindingCauses = appendCause(origin.bindingCauses, cause)
			origins[key] = origin
		}
	}
	return joined
}

// mergeInto 弱并入（循环体回写）：只增不杀。
// 循环体内的强杀不外溢（循环外变量保持进入前的污点），新增 origin 以
// possible 呈现（loop-carried taint 属 may-taint）。
func mergeInto(base taintState, delta taintState) {
	for path, origins := range delta {
		if base[path] == nil {
			base[path] = newOriginSet()
		}
		for key, origin := range origins {
			if _, exists := base[path][key]; exists {
				continue
			}
			origin.possible = true
			base[path][key] = origin
		}
	}
}

// accessPath 表达式 → 规范化 access path；非可达形态返回空串。
// 支持链式字段与索引：`req.UserID`、`values["sql"]`、`arr[i]`→`arr[*]`、
// `m[k1][k2]`→`m[*][*]`、`(*p).F`→`p.F`。
func accessPath(expr ast.Expr) string {
	switch node := expr.(type) {
	case *ast.Ident:
		return node.Name
	case *ast.ParenExpr:
		return accessPath(node.X)
	case *ast.StarExpr:
		return accessPath(node.X)
	case *ast.SelectorExpr:
		base := accessPath(node.X)
		if base == "" {
			return ""
		}
		return base + "." + node.Sel.Name
	case *ast.IndexExpr:
		base := accessPath(node.X)
		if base == "" {
			return ""
		}
		return base + "[" + indexKey(node.Index) + "]"
	case *ast.SliceExpr:
		return accessPath(node.X)
	}
	return ""
}

// indexKey 字面量索引保留原值（字段/容器敏感），非常量索引归一为 `*`。
func indexKey(expr ast.Expr) string {
	switch node := expr.(type) {
	case *ast.BasicLit:
		if node.Kind == token.STRING {
			if unquoted, err := strconv.Unquote(node.Value); err == nil {
				return `"` + unquoted + `"`
			}
		}
		return node.Value
	case *ast.Ident:
		if node.Name == "true" || node.Name == "false" || node.Name == "nil" {
			return node.Name
		}
	}
	return "*"
}

// splitAccessBase 取 access path 的基础对象名。
func splitAccessBase(path string) (string, bool) {
	if index := strings.Index(path, "["); index >= 0 {
		return path[:index], true
	}
	if index := strings.Index(path, "."); index >= 0 {
		return path[:index], false
	}
	return path, false
}
