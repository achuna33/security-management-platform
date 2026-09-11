// Package stream 是 Dify 流式客户端(对应 Java DifyStreamClient,设计方案 §4.5):
// SSE 调用 /v1/chat-messages 的语义最多、最需逐条对齐的组件。
// 并发模型:每次调用 1 个执行 goroutine + 1 个空闲看门狗;取消走 context
// (替代 Java StreamHandle.disconnect);错误文案逐字一致(前端有匹配逻辑,禁止改写)。
package stream

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// Event 对应 Java StreamEvent:单条 SSE 事件的解析视图。
type Event struct {
	EventType      string
	TaskID         string
	MessageID      string
	ConversationID string
	// Answer 用户可见 answer 增量(空串表示本条无增量)。
	Answer string
	// Thinking 思考增量(含工作流进度行,空串表示无)。
	Thinking string
	// Message 可读错误/终态消息(经 humanizeModelError)。
	Message string
}

// Callbacks 回调组;OnComplete/OnError 互斥且至多一次(对齐 Java callbackDone)。
type Callbacks struct {
	OnEvent    func(Event)
	OnComplete func(conversationID string)
	OnError    func(message string)
}

// Client 流式客户端。固定凭证与惰性 supplier 二选一;supplier 支持密钥轮换免重启。
type Client struct {
	APIKey      string
	APIURL      string
	KeySupplier func() string
	URLSupplier func() string
	HTTP        *http.Client

	// 可注入的时序参数(默认与 Java 常量一致;单测缩短)。
	readIdleTimeout  time.Duration // 单次读空闲超时(Java READ_TIMEOUT_MS)
	retryBackoff     time.Duration // 重试退避基数(Java RETRY_BACKOFF_MS)
	convRebuildPause time.Duration // conversation_not_exists 后的重试停顿
	maxAttempts      int
}

// New 构造默认客户端(拨号 10s、响应头 120s;读空闲看门狗见 SendStreaming)。
func New(apiURL, apiKey string) *Client {
	return &Client{
		APIKey:           apiKey,
		APIURL:           apiURL,
		HTTP:             DefaultHTTPClient(),
		readIdleTimeout:  120 * time.Second,
		retryBackoff:     1200 * time.Millisecond,
		convRebuildPause: 200 * time.Millisecond,
		maxAttempts:      2,
	}
}

// DefaultHTTPClient 对应 Java 连接 10s / 读 120s 超时:
// 拨号与 TLS 握手 10s,响应头 120s;SSE 体的读空闲由 SendStreaming 的看门狗负责
// (http.Client 不设整体 Timeout,总超时交给上层 ctx)。
func DefaultHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 120 * time.Second,
			IdleConnTimeout:       90 * time.Second,
		},
	}
}

// Handle 可取消句柄(对应 Java StreamHandle)。
type Handle struct {
	cancelled atomic.Bool
	cancel    context.CancelFunc
}

// Cancel 取消流式调用:置位并断开底层请求。
func (h *Handle) Cancel() {
	if h == nil {
		return
	}
	h.cancelled.Store(true)
	if h.cancel != nil {
		h.cancel()
	}
}

// IsCancelled 是否已取消。
func (h *Handle) IsCancelled() bool { return h != nil && h.cancelled.Load() }

// SendStreaming 发送流式消息(带 conversationId,支持多轮对话)。异步执行,
// 返回可取消句柄;onComplete 携带最终 conversation_id。
//
// 重试纪律(与 Java 一致):最多 2 次尝试;可重试状态码 408/425/429/5xx;
// 仅在尚未收到任何流事件时重试;conversation_not_exists(404)清空会话透明重建。
func (c *Client) SendStreaming(ctx context.Context, query string, inputs map[string]any,
	userID, conversationID string, cb Callbacks) *Handle {
	runCtx, cancel := context.WithCancel(ctx)
	handle := &Handle{cancel: cancel}

	var callbackDone atomic.Bool
	onceError := func(message string) {
		if callbackDone.CompareAndSwap(false, true) && cb.OnError != nil {
			cb.OnError(message)
		}
	}
	onceComplete := func(convID string) {
		if callbackDone.CompareAndSwap(false, true) && cb.OnComplete != nil {
			cb.OnComplete(convID)
		}
	}

	go func() {
		defer cancel()
		lastConversationID := conversationID
		lastErrorMessage := ""
		for attempt := 1; attempt <= c.attemptLimit(); attempt++ {
			if handle.IsCancelled() {
				onceError("模型调用已取消")
				return
			}
			hasStreamEvent := false
			var idleFired atomic.Bool
			_, retry, errMessage, cancelled := c.attemptOnce(runCtx, handle,
				query, inputs, userID, &lastConversationID, &hasStreamEvent,
				&idleFired, cb, attempt)
			if cancelled {
				onceError("模型响应超时或已取消")
				return
			}
			if errMessage != "" {
				lastErrorMessage = errMessage
			}
			if retry {
				continue
			}
			if errMessage != "" {
				onceError(errMessage)
				return
			}
			onceComplete(lastConversationID)
			return
		}
		fallback := lastErrorMessage
		if strings.TrimSpace(fallback) == "" {
			fallback = "模型服务暂不可用，请稍后重试"
		}
		onceError(fallback)
	}()
	return handle
}

// attemptOnce 执行一次尝试。
// 返回:(占位 convID 固定空串, 是否应重试, 致命错误文案(空串=成功), 是否因取消中断)。
func (c *Client) attemptOnce(ctx context.Context, handle *Handle,
	query string, inputs map[string]any, userID string,
	lastConversationID *string, hasStreamEvent *bool, idleFired *atomic.Bool,
	cb Callbacks, attempt int) (string, bool, string, bool) {

	currentAPIKey := c.APIKey
	if c.KeySupplier != nil {
		currentAPIKey = c.KeySupplier()
	}
	currentAPIURL := c.APIURL
	if c.URLSupplier != nil {
		currentAPIURL = c.URLSupplier()
	}

	body := map[string]any{
		"query":         query,
		"user":          userID,
		"inputs":        inputs,
		"response_mode": "streaming",
	}
	if strings.TrimSpace(*lastConversationID) != "" {
		body["conversation_id"] = *lastConversationID
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return "", false, err.Error(), false
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, currentAPIURL, bytes.NewReader(payload))
	if err != nil {
		return "", false, err.Error(), false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+currentAPIKey)
	req.Header.Set("Accept", "text/event-stream")

	// 每次尝试派生独立 ctx:看门狗只取消当前尝试,不毒化后续重试
	// (Java 每次尝试新建连接,无跨尝试取消语义)。
	attemptCtx, attemptCancel := context.WithCancel(ctx)
	defer attemptCancel()

	// 读空闲看门狗覆盖整个尝试(含响应头等待——Java readTimeout 同样作用于
	// getResponseCode);每次成功读到行即重置;触发时 cancel 断流。
	watchdog := time.AfterFunc(c.readIdleTimeout, func() {
		idleFired.Store(true)
		attemptCancel()
	})
	defer watchdog.Stop()

	req = req.WithContext(attemptCtx)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		// 看门狗触发的 cancel 属于读空闲超时(Java SocketTimeoutException 分支),
		// 优先于取消分类;仅上层主动取消才按取消文案
		if idleFired.Load() || (isTimeoutError(attemptCtx, err, idleFired) && !handle.IsCancelled()) {
			return "", !*hasStreamEvent && attempt < c.attemptLimit(),
				"模型流式响应超时，请稍后重试", false
		}
		if handle.IsCancelled() || ctx.Err() != nil {
			return "", false, "", true
		}
		return "", !*hasStreamEvent && attempt < c.attemptLimit(),
			"模型网络调用失败，请检查网络后重试", false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		errorBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		// 会话不存在:清空 conversationId 重试,开启新会话(透明处理)
		if resp.StatusCode == http.StatusNotFound && *lastConversationID != "" &&
			strings.Contains(strings.ToLower(string(errorBody)), "conversation_not_exists") {
			*lastConversationID = ""
			c.sleep(ctx, c.convRebuildPause)
			return "", true, "", false
		}
		readableError := BuildReadableError(resp.StatusCode, string(errorBody))
		if isRetryableStatus(resp.StatusCode) && attempt < c.attemptLimit() {
			c.sleep(ctx, c.retryBackoff*time.Duration(attempt))
			return "", true, "", false
		}
		return "", false, readableError, false
	}

	reader := bufio.NewReaderSize(resp.Body, 64*1024)
	currentSseEvent := ""
	var dataBuilder strings.Builder

	process := func() {
		if dataBuilder.Len() == 0 {
			return
		}
		*hasStreamEvent = true
		if convID := c.processEventData(currentSseEvent, dataBuilder.String(), cb); convID != "" {
			*lastConversationID = convID
		}
		dataBuilder.Reset()
	}

	for {
		watchdog.Reset(c.readIdleTimeout)
		line, readErr := reader.ReadString('\n')
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed != "" || readErr == nil {
			switch {
			case strings.HasPrefix(trimmed, "event:"):
				process()
				currentSseEvent = strings.TrimSpace(trimmed[len("event:"):])
			case strings.HasPrefix(trimmed, "data:"):
				data := strings.TrimSpace(trimmed[len("data:"):])
				if data != "[DONE]" {
					dataBuilder.WriteString(data)
				}
			case trimmed == "":
				process()
				currentSseEvent = ""
			}
		}
		if readErr != nil {
			break
		}
		if handle.IsCancelled() {
			break
		}
	}
	if idleFired.Load() {
		// 读空闲超时:尚未收到流事件时退避重试(对齐 Java 超时分支)
		return "", !*hasStreamEvent && attempt < c.attemptLimit(),
			"模型流式响应超时，请稍后重试", false
	}
	if !handle.IsCancelled() {
		process()
	}
	if handle.IsCancelled() || ctx.Err() != nil {
		return "", false, "", true
	}
	return "", false, "", false
}

// processEventData 解析单条 SSE data 并触发回调;返回本条数据中的 conversation_id。
// Dify 的事件类型在 JSON 的 "event" 字段中,SSE event: 行通常不存在。
func (c *Client) processEventData(sseEventType, data string, cb Callbacks) string {
	if data == "" {
		return ""
	}
	var jsonRoot map[string]any
	if err := json.Unmarshal([]byte(data), &jsonRoot); err != nil {
		return ""
	}
	event := Event{
		EventType: resolveEventType(jsonRoot, sseEventType),
	}
	event.TaskID = jsonString(jsonRoot, "task_id")
	event.MessageID = jsonString(jsonRoot, "message_id")
	event.Answer = ExtractStreamAnswerText(jsonRoot, event.EventType)
	event.Thinking = ExtractStreamThinkingText(jsonRoot, event.EventType)
	if progress := ExtractWorkflowProgressText(jsonRoot, event.EventType); progress != "" {
		if event.Thinking == "" {
			event.Thinking = progress
		} else {
			event.Thinking += progress
		}
	}
	event.ConversationID = jsonString(jsonRoot, "conversation_id")
	event.Message = HumanizeModelError(ExtractReadableMessage(jsonRoot))

	if cb.OnEvent != nil {
		cb.OnEvent(event)
	}
	return event.ConversationID
}

func resolveEventType(jsonRoot map[string]any, sseEventType string) string {
	if v := strings.TrimSpace(jsonString(jsonRoot, "event")); v != "" {
		return v
	}
	if v := strings.TrimSpace(sseEventType); v != "" {
		return v
	}
	return "message"
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) attemptLimit() int {
	if c.maxAttempts > 0 {
		return c.maxAttempts
	}
	return 2
}

func (c *Client) sleep(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func cancelFrom(h *Handle) {
	if h != nil && h.cancel != nil {
		h.cancel()
	}
}

// isTimeoutError 分类超时:看门狗触发、ctx 截止或网络层超时
// (对应 Java SocketTimeoutException 分支)。
func isTimeoutError(ctx context.Context, err error, idleFired *atomic.Bool) bool {
	if idleFired != nil && idleFired.Load() {
		return true
	}
	if ctx.Err() == context.DeadlineExceeded {
		return true
	}
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return true
	}
	if strings.Contains(err.Error(), "context deadline exceeded") {
		return true
	}
	return false
}

func isRetryableStatus(code int) bool {
	return code == 408 || code == 425 || code == 429 || code >= 500
}

// jsonString 取顶层字符串字段(非字符串值按 Java String.valueOf 语义字符串化)。
func jsonString(root map[string]any, key string) string {
	value, ok := root[key]
	if !ok || value == nil {
		return ""
	}
	return stringifyValue(value)
}

// stringifyValue 与 Java String.valueOf 对齐的字符串化。
func stringifyValue(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case bool:
		return fmt.Sprintf("%t", v)
	case float64:
		return trimFloat(v)
	case map[string]any, []any:
		raw, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(raw)
	default:
		return fmt.Sprint(v)
	}
}

func trimFloat(v float64) string {
	if v == float64(int64(v)) {
		return fmt.Sprintf("%d.0", int64(v)) // Java double 打印 1.0 形态
	}
	return fmt.Sprintf("%g", v)
}

// SetRetryTiming 设置重试退避与会话重建停顿(单测加速用;生产保持 New 的默认值)。
func (c *Client) SetRetryTiming(backoff, convRebuildPause time.Duration) {
	if backoff > 0 {
		c.retryBackoff = backoff
	}
	if convRebuildPause > 0 {
		c.convRebuildPause = convRebuildPause
	}
}
