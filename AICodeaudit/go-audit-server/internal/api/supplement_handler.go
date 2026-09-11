package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"com.codeaudit/go-audit-server/internal/supplement"
)

// supplementMethodsPath Dify DSL 中 HTTP 节点回调的固定路径(迁移红线,不得变更)。
const supplementMethodsPath = "/api/ai-audit/supplement-methods"

// supplementRequestBody 对应 Java SupplementMethodsApiRequest(字段名 wire 一致)。
type supplementRequestBody struct {
	AuditToken       string   `json:"auditToken"`
	RequestedMethods []string `json:"requestedMethods"`
	Method           string   `json:"method"`
	Reason           string   `json:"reason"`
}

// supplementItemJSON items 元素(字段名/顺序与 Java Controller 组装一致)。
type supplementItemJSON struct {
	Requested         string  `json:"requested"`
	ResolvedSignature *string `json:"resolvedSignature"`
	Status            *string `json:"status"`
	Message           *string `json:"message"`
}

// supplementQuotaJSON quota 对象(字段顺序与 Java LinkedHashMap 一致)。
type supplementQuotaJSON struct {
	MaxPerRound   int `json:"maxPerRound"`
	SentThisRound int `json:"sentThisRound"`
	TotalSent     int `json:"totalSent"`
}

// supplementOKBody 成功响应(字段顺序与 Java Controller LinkedHashMap 一致)。
type supplementOKBody struct {
	SupplementInDifyGlobal    bool                 `json:"supplementInDifyGlobal"`
	SupplementInDifyFlag      bool                 `json:"supplementInDifyFlag"`
	SupplementInDifyEffective bool                 `json:"supplementInDifyEffective"`
	OK                        bool                 `json:"ok"`
	SupplementText            *string              `json:"supplementText"`
	Guidance                  *string              `json:"guidance"`
	Items                     []supplementItemJSON `json:"items"`
	Quota                     supplementQuotaJSON  `json:"quota"`
}

// SupplementHandler POST /api/ai-audit/supplement-methods(对应 Java SupplementMethodController)。
//
// 鉴权:短 TTL audit_token(本接口无 JWT 依赖,网关侧 permitAll);
// 灰度:SupplementInDifyPolicy 全局/项目门禁。
type SupplementHandler struct {
	policy  *supplement.Policy
	store   *supplement.RuntimeStore
	service *supplement.MethodService
}

// NewSupplementHandler 装配 handler。
func NewSupplementHandler(policy *supplement.Policy, store *supplement.RuntimeStore,
	service *supplement.MethodService) *SupplementHandler {
	return &SupplementHandler{policy: policy, store: store, service: service}
}

func (h *SupplementHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeSupplementError(w, errorCode{"METHOD_NOT_ALLOWED", http.StatusMethodNotAllowed, false, "HTTP 方法不支持"},
			"method not allowed", h.policy.GloballyEnabled(), false)
		return
	}
	globallyEnabled := h.policy.GloballyEnabled()

	var body supplementRequestBody
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err == nil && len(raw) > 0 {
			_ = json.Unmarshal(raw, &body) // 解析失败按空请求处理,统一走 auditToken required
		}
	}
	if strings.TrimSpace(body.AuditToken) == "" {
		writeSupplementError(w, errBadRequest, "auditToken required", globallyEnabled, false)
		return
	}
	binding := h.store.Resolve(body.AuditToken)
	if binding == nil {
		writeSupplementError(w, errUnauthorized, "invalid or expired auditToken", globallyEnabled, false)
		return
	}
	if !h.policy.IsEnabled(binding.Session.ProjectID) {
		writeSupplementError(w, errForbidden, "supplement-in-dify disabled", globallyEnabled, true)
		return
	}

	request := &supplement.Request{
		ProjectID:           binding.Session.ProjectID,
		DefectID:            binding.Session.DefectID,
		PathID:              binding.Session.PathID,
		PathKeyHash:         binding.Session.PathKeyHash,
		Reason:              body.Reason,
		RequestedMethods:    body.RequestedMethods,
		LegacyMethod:        body.Method,
		AlreadySupplemented: binding.Session.SupplementedSignatures,
	}
	result := h.service.Resolve(binding.AuditContext, binding.Archive, binding.MethodBlocks, request)

	items := make([]supplementItemJSON, 0, len(result.Items))
	for _, item := range result.Items {
		jsonItem := supplementItemJSON{Requested: item.Requested}
		if item.ResolvedSignature != "" {
			jsonItem.ResolvedSignature = &item.ResolvedSignature
		}
		if item.Status != "" {
			status := string(item.Status)
			jsonItem.Status = &status
		}
		if item.Message != "" {
			jsonItem.Message = &item.Message
		}
		items = append(items, jsonItem)
	}
	var supplementText, guidance *string
	if result.SupplementText != "" {
		supplementText = &result.SupplementText
	}
	if result.Guidance != "" {
		guidance = &result.Guidance
	}
	writeJSON(w, http.StatusOK, supplementOKBody{
		SupplementInDifyGlobal:    globallyEnabled,
		SupplementInDifyFlag:      globallyEnabled,
		SupplementInDifyEffective: true,
		OK:                        result.OK,
		SupplementText:            supplementText,
		Guidance:                  guidance,
		Items:                     items,
		Quota: supplementQuotaJSON{
			MaxPerRound:   result.MaxPerRound,
			SentThisRound: result.SentThisRound,
			TotalSent:     result.TotalSent,
		},
	})
}
