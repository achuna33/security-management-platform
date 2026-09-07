package analyzer

import (
	_ "embed"
	"encoding/json"
	"os"
	"sort"
	"strings"

	"com.codeaudit/go-analysis-worker/internal/model"
)

//go:embed catalog/go-sink-catalog.json
var embeddedSinkCatalog []byte

const sinkCatalogEnv = "GO_ANALYSIS_WORKER_SINK_CATALOG"

// 危险参数位判定策略（写入 SINK 证据步 attributes，对齐 Java dangerousArgumentPolicy）。
const (
	argPolicyRuleExplicit = "RULE_EXPLICIT"
	argPolicyCatalogMatch = "CATALOG_MATCH"
	argPolicyAnyArgument  = "ANY_ARGUMENT"
)

type sinkCatalogEntry struct {
	Match    string `json:"match"`
	Args     []int  `json:"args"`
	Receiver string `json:"receiver,omitempty"`
	Note     string `json:"note,omitempty"`
}

// matchesReceiver 接收者静态类型（去指针、取限定名尾段）是否命中条目声明。
func (entry sinkCatalogEntry) matchesReceiver(typeBase string) bool {
	if entry.Receiver == "" {
		return false
	}
	// `*sql.DB` / `sql.DB` / `gorm.DB` 尾段对齐（导入路径前缀丢失时按尾段比较）。
	declared := strings.TrimPrefix(entry.Receiver, "*")
	base := strings.TrimPrefix(typeBase, "*")
	if index := strings.LastIndex(base, "/"); index >= 0 {
		base = base[index+1:]
	}
	return declared == base
}

type sinkCatalog struct {
	DefaultArgs []int              `json:"defaultArgs"`
	Sinks       []sinkCatalogEntry `json:"sinks"`
}

// loadSinkCatalog 加载 sink 目录：默认内嵌，环境变量指向同格式 JSON 时外部覆盖；
// 外部加载失败回退内嵌并告警（对齐 Java AUDIT_TAINT_SINK_CATALOG 契约）。
func loadSinkCatalog() (*sinkCatalog, []model.AnalysisWarning) {
	if override := strings.TrimSpace(os.Getenv(sinkCatalogEnv)); override != "" {
		data, err := os.ReadFile(override)
		if err == nil {
			if catalog, parseErr := parseSinkCatalog(data); parseErr == nil {
				return catalog, nil
			} else {
				return mustEmbeddedSinkCatalog(), []model.AnalysisWarning{warning(
					"GO_SINK_CATALOG_INVALID",
					"sink catalog override is invalid, falling back to embedded catalog: "+parseErr.Error(),
					"RULE_PACK", "WARNING")}
			}
		}
		return mustEmbeddedSinkCatalog(), []model.AnalysisWarning{warning(
			"GO_SINK_CATALOG_INVALID",
			"sink catalog override unreadable, falling back to embedded catalog: "+err.Error(),
			"RULE_PACK", "WARNING")}
	}
	return mustEmbeddedSinkCatalog(), nil
}

func mustEmbeddedSinkCatalog() *sinkCatalog {
	catalog, err := parseSinkCatalog(embeddedSinkCatalog)
	if err != nil {
		// 内嵌目录随二进制发布，解析失败属构建缺陷，给空目录保持可用
		//（危险参数位退化为 ANY_ARGUMENT → INCONCLUSIVE，不产出权威判定）。
		return &sinkCatalog{}
	}
	return catalog
}

func parseSinkCatalog(data []byte) (*sinkCatalog, error) {
	var catalog sinkCatalog
	if err := json.Unmarshal(data, &catalog); err != nil {
		return nil, err
	}
	// 匹配顺序：条目按 match 长度降序（.querycontext 必须先于 .query），首条命中生效。
	sort.SliceStable(catalog.Sinks, func(i, j int) bool {
		return len(catalog.Sinks[i].Match) > len(catalog.Sinks[j].Match)
	})
	return &catalog, nil
}

// lookup 按调用文本（小写子串）查目录；命中返回条目参数位。未命中不再回退
// defaultArgs（GO-012：无依据的默认参数位不安全，交由 ANY_ARGUMENT → INCONCLUSIVE）。
func (c *sinkCatalog) lookup(callText string) ([]int, bool) {
	if c == nil {
		return nil, false
	}
	lower := strings.ToLower(callText)
	for _, entry := range c.Sinks {
		if entry.Match == "" {
			continue
		}
		if strings.Contains(lower, entry.Match) {
			return entry.Args, true
		}
	}
	return nil, false
}

// receiverEntry 按方法名（小写）查携带接收者声明的目录条目，
// 供 sink 身份级别判定（RECEIVER_TYPED）使用。
func (c *sinkCatalog) receiverEntry(lowerMethodName string) (sinkCatalogEntry, bool) {
	if c == nil {
		return sinkCatalogEntry{}, false
	}
	for _, entry := range c.Sinks {
		if entry.Receiver != "" && strings.TrimPrefix(entry.Match, ".") == lowerMethodName {
			return entry, true
		}
	}
	return sinkCatalogEntry{}, false
}

// dangerousArgumentIndexes 参数位优先级（设计 §3.4）：
// 规则显式 sinkArgumentIndices > 目录命中 > 任一污染参数（ANY_ARGUMENT 兜底，
// 判定封顶 INCONCLUSIVE，GO-012）。
func (s *analysisState) dangerousArgumentIndexes(currentRule rule, callText string) ([]int, string) {
	if len(currentRule.sinkArgumentIndexes) > 0 {
		return append([]int(nil), currentRule.sinkArgumentIndexes...), argPolicyRuleExplicit
	}
	if args, ok := s.sinkCatalog.lookup(callText); ok {
		return append([]int(nil), args...), argPolicyCatalogMatch
	}
	return nil, argPolicyAnyArgument
}
