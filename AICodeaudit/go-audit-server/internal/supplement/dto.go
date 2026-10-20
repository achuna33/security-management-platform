// Package supplement 补码域(对应 Java audit/ai/supplement 包):
// 供编排器在进程内按需取码,含 token 签发/校验、运行时绑定与开关门禁。
// 历史 HTTP 补码回调契约已随 Dify 拆除下线(P4/TODO-157)。
package supplement

// Status 单条补码请求的解析结果状态(与 Java SupplementMethodStatus 枚举名一致,wire 直接输出)。
type Status string

const (
	// StatusFound 已取到方法体。
	StatusFound Status = "FOUND"
	// StatusMissing 证据闭包/归档中找不到实现。
	StatusMissing Status = "MISSING"
	// StatusAmbiguous 多个候选,拒绝猜测。
	StatusAmbiguous Status = "AMBIGUOUS"
	// StatusOutOfClosure 明确不在当前 finding 证据闭包内。
	StatusOutOfClosure Status = "OUT_OF_CLOSURE"
	// StatusAlreadySent 本会话已补发过,跳过。
	StatusAlreadySent Status = "ALREADY_SENT"
	// StatusInvalid 请求格式无效(空签名等)。
	StatusInvalid Status = "INVALID"
)

// Request 单次补码解析请求(对应 Java SupplementMethodRequest)。
type Request struct {
	ProjectID   int64
	DefectID    int64
	PathID      int64
	PathKeyHash string
	Reason      string
	// RequestedMethods 优先使用;与 LegacyMethod 合并。
	RequestedMethods []string
	// LegacyMethod 兼容旧协议单字段 method。
	LegacyMethod string
	// AlreadySupplemented 本会话已补发过的签名(会被就地更新)。
	AlreadySupplemented *StringSet
}

// Item 单条补码请求的解析结果(对应 Java SupplementMethodItem)。
type Item struct {
	Requested         string
	ResolvedSignature string
	Status            Status
	Message           string
	// Chunk 单方法补码文本片段(FOUND 时可能有值)。
	Chunk string
}

// Result 一次补码解析的汇总结果(对应 Java SupplementMethodResult)。
type Result struct {
	OK bool
	// SupplementText 拼好的补码正文;无有效片段时为空串(序列化为 null)。
	SupplementText string
	Items          []Item
	MaxPerRound    int
	SentThisRound  int
	TotalSent      int
	// Guidance 模型未提供任何签名时的提示文案。
	Guidance string
}

// GuidanceOnly 空请求兜底结果(与 Java SupplementMethodResult.guidanceOnly 一致)。
func GuidanceOnly(guidance string) *Result {
	return &Result{
		OK:             true,
		SupplementText: guidance,
		Guidance:       guidance,
		MaxPerRound:    MaxMethodsPerRound,
		Items:          []Item{},
	}
}

// StringSet 有序去重集合(对齐 Java LinkedHashSet 语义:插入序 + 去重)。
type StringSet struct {
	items []string
	index map[string]struct{}
}

// NewStringSet 构造集合,初始元素保持给定顺序。
func NewStringSet(initial ...string) *StringSet {
	set := &StringSet{index: map[string]struct{}{}}
	for _, item := range initial {
		set.Add(item)
	}
	return set
}

// Add 插入元素;已存在时不改变顺序。
func (s *StringSet) Add(value string) {
	if s.index == nil {
		s.index = map[string]struct{}{}
	}
	if _, exists := s.index[value]; !exists {
		s.index[value] = struct{}{}
		s.items = append(s.items, value)
	}
}

// Contains 判断是否包含。
func (s *StringSet) Contains(value string) bool {
	_, exists := s.index[value]
	return exists
}

// Len 集合大小。
func (s *StringSet) Len() int { return len(s.items) }

// Items 有序快照。
func (s *StringSet) Items() []string {
	out := make([]string, len(s.items))
	copy(out, s.items)
	return out
}
