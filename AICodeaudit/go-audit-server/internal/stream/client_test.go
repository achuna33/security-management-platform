package stream

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newFastClient 构造时序参数压到毫秒级的客户端(默认值在 New 中,生产不受影响)。
func newFastClient(t *testing.T, url string) *Client {
	t.Helper()
	client := New(url, "test-key")
	client.retryBackoff = time.Millisecond
	client.convRebuildPause = time.Millisecond
	return client
}

// await 等待回调完成信号。
func await(t *testing.T, done chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("callback timeout")
	}
}

// awaitString 等待带值回调完成信号。
func awaitString(t *testing.T, done chan string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("callback timeout")
	}
}

func sseLines(events ...string) string {
	return strings.Join(events, "\n") + "\n"
}

func TestSendStreamingHappyPath(t *testing.T) {
	var mu sync.Mutex
	var events []Event
	var answer strings.Builder
	var thinking strings.Builder
	done := make(chan struct{})
	var completedID string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, sseLines(
			`data: {"event":"workflow_started","conversation_id":"conv-1"}`,
			``,
			`data: {"event":"node_started","data":{"title":"代码审计大模型"}}`,
			``,
			`data: {"event":"message","answer":"第一段","conversation_id":"conv-1"}`,
			``,
			`data: {"event":"text_chunk","data":{"text":"第二段"},"conversation_id":"conv-1"}`,
			``,
			`data: {"event":"text_chunk","data":{"text":"1788001000007.json_text1776752651592.text"},"conversation_id":"conv-1"}`,
			``,
			`data: {"event":"message_end","conversation_id":"conv-1"}`,
			``,
		))
	}))
	defer server.Close()

	client := newFastClient(t, server.URL)
	handle := client.SendStreaming(context.Background(), "审计这个缺陷", map[string]any{"a": 1},
		"user-1", "", Callbacks{
			OnEvent: func(event Event) {
				mu.Lock()
				defer mu.Unlock()
				events = append(events, event)
				answer.WriteString(event.Answer)
				thinking.WriteString(event.Thinking)
			},
			OnComplete: func(conversationID string) {
				completedID = conversationID
				close(done)
			},
			OnError: func(message string) { t.Errorf("unexpected error: %s", message); close(done) },
		})
	defer handle.Cancel()
	await(t, done)

	mu.Lock()
	defer mu.Unlock()
	if got := answer.String(); got != "第一段第二段" {
		t.Fatalf("answer mismatch: %q", got)
	}
	// 残片整段丢弃,不进入 answer
	if strings.Contains(answer.String(), "1788001000007") {
		t.Fatal("residue leaked into answer")
	}
	thinkingText := thinking.String()
	if !strings.Contains(thinkingText, "▸ 工作流已开始\n") ||
		!strings.Contains(thinkingText, "▸ 代码审计大模型 …\n") {
		t.Fatalf("progress lines missing from thinking: %q", thinkingText)
	}
	if completedID != "conv-1" {
		t.Fatalf("completed conversation id mismatch: %q", completedID)
	}
	// message_end 为控制事件:有事件回调但无 answer
	var endSeen bool
	for _, event := range events {
		if event.EventType == "message_end" {
			endSeen = true
			if event.Answer != "" {
				t.Fatal("control event must carry no answer")
			}
		}
	}
	if !endSeen {
		t.Fatal("message_end event missing")
	}
}

func TestSseDataLinesMergedWithoutSeparator(t *testing.T) {
	var mu sync.Mutex
	var answers []string
	done := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, sseLines(
			`data: {"event":"message","ans`,
			`data: wer":"AB"}`,
			``,
		))
	}))
	defer server.Close()

	client := newFastClient(t, server.URL)
	client.SendStreaming(context.Background(), "q", nil, "u", "", Callbacks{
		OnEvent: func(event Event) {
			mu.Lock()
			answers = append(answers, event.Answer)
			mu.Unlock()
		},
		OnComplete: func(string) { close(done) },
		OnError:    func(string string) {},
	})
	await(t, done)

	mu.Lock()
	defer mu.Unlock()
	if len(answers) != 1 || answers[0] != "AB" {
		t.Fatalf("merged answer mismatch: %v", answers)
	}
}

func TestWorkflowFinishedOutputsAsAnswer(t *testing.T) {
	done := make(chan struct{})
	var answer string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, sseLines(
			`data: {"event":"workflow_finished","data":{"status":"succeeded","outputs":{"text":"{\"is_vulnerable\":\"存在漏洞！\"}"}},"conversation_id":"c9"}`,
			``,
		))
	}))
	defer server.Close()

	client := newFastClient(t, server.URL)
	client.SendStreaming(context.Background(), "q", nil, "u", "", Callbacks{
		OnEvent:    func(event Event) { answer += event.Answer },
		OnComplete: func(string) { close(done) },
		OnError:    func(string string) { t.Error("unexpected error") },
	})
	await(t, done)
	if !strings.Contains(answer, "存在漏洞！") {
		t.Fatalf("workflow outputs must surface as answer: %q", answer)
	}
}

func TestConversationNotExistsTransparentRebuild(t *testing.T) {
	var requests []map[string]any
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		requests = append(requests, body)
		mu.Unlock()
		if _, exists := body["conversation_id"]; exists {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"conversation_not_exists","message":"Conversation Not Exists."}`))
			return
		}
		fmt.Fprint(w, sseLines(
			`data: {"event":"message","answer":"新会话回答","conversation_id":"conv-new"}`,
			``,
		))
	}))
	defer server.Close()

	done := make(chan string)
	client := newFastClient(t, server.URL)
	client.SendStreaming(context.Background(), "q", nil, "u", "conv-stale", Callbacks{
		OnComplete: func(conversationID string) { done <- conversationID },
		OnError:    func(message string) { t.Errorf("unexpected error: %s", message); done <- "" },
	})
	select {
	case convID := <-done:
		if convID != "conv-new" {
			t.Fatalf("rebuilt conversation mismatch: %q", convID)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(requests))
	}
	if _, exists := requests[1]["conversation_id"]; exists {
		t.Fatal("retry must drop conversation_id")
	}
}

func TestRetryOn429ThenSuccess(t *testing.T) {
	var count int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count++
		if count == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"code":"rate_limited","message":"too many"}`))
			return
		}
		fmt.Fprint(w, sseLines(`data: {"event":"message","answer":"ok"}`, ``))
	}))
	defer server.Close()

	done := make(chan string)
	client := newFastClient(t, server.URL)
	client.SendStreaming(context.Background(), "q", nil, "u", "", Callbacks{
		OnComplete: func(string) { done <- "" },
		OnError:    func(message string) { t.Errorf("unexpected error: %s", message); done <- "" },
	})
	awaitString(t, done)
	if count != 2 {
		t.Fatalf("expected retry, request count=%d", count)
	}
}

func TestRetryExhaustedFailsWithReadableError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"code":"rate_limited","message":"too many requests"}`))
	}))
	defer server.Close()

	done := make(chan string)
	client := newFastClient(t, server.URL)
	client.SendStreaming(context.Background(), "q", nil, "u", "", Callbacks{
		OnComplete: func(string) { t.Error("must not complete") },
		OnError:    func(message string) { done <- message },
	})
	select {
	case message := <-done:
		// humanize 优先于 code 形态(与 Java buildReadableError 同序):
		// "too many requests" 命中限流文案
		if message != "模型调用触发限流，请稍后重试或降低并发。" {
			t.Fatalf("error mismatch:\n got: %s", message)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
}

func TestNonRetryableErrorReadableCodeForm(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":"invalid_param","message":"bad input"}`))
	}))
	defer server.Close()

	done := make(chan string)
	client := newFastClient(t, server.URL)
	client.SendStreaming(context.Background(), "q", nil, "u", "", Callbacks{
		OnComplete: func(string) { t.Error("must not complete") },
		OnError:    func(message string) { done <- message },
	})
	select {
	case message := <-done:
		want := "模型报错（HTTP 400, code=invalid_param）: bad input"
		if message != want {
			t.Fatalf("error mismatch:\n got: %s\nwant: %s", message, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
}

func TestNetworkErrorRetriesThenFails(t *testing.T) {
	// 指向未监听端口:拨号失败走网络错误分支,无流事件则重试
	client := newFastClient(t, "http://127.0.0.1:1/v1/chat-messages")
	client.maxAttempts = 3
	done := make(chan string)
	client.SendStreaming(context.Background(), "q", nil, "u", "", Callbacks{
		OnComplete: func(string) { t.Error("must not complete") },
		OnError: func(message string) {
			done <- message
		},
	})
	select {
	case message := <-done:
		if message != "模型网络调用失败，请检查网络后重试" {
			t.Fatalf("error mismatch: %s", message)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
}

func TestIdleWatchdogTimeoutWithoutRetryAfterFirstEvent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		fmt.Fprint(w, sseLines(`data: {"event":"message","answer":"部分"}`, ``))
		flusher.Flush()
		// 首事件已真正下发;挂起等待客户端看门狗断连
		<-r.Context().Done()
	}))
	defer server.Close()

	done := make(chan string)
	client := newFastClient(t, server.URL)
	client.readIdleTimeout = 80 * time.Millisecond
	client.SendStreaming(context.Background(), "q", nil, "u", "", Callbacks{
		OnComplete: func(string) { t.Error("must not complete") },
		OnError:    func(message string) { done <- message },
	})
	select {
	case message := <-done:
		// 已收到流事件 → 不重试,直接超时文案
		if message != "模型流式响应超时，请稍后重试" {
			t.Fatalf("error mismatch: %s", message)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
}

func TestIdleWatchdogRetriesWhenNoStreamEvent(t *testing.T) {
	var count int32
	testDone := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&count, 1)
		w.Header().Set("Content-Type", "text/event-stream")
		// 一次尝试都不写数据,纯挂起 → 看门狗触发且无流事件 → 重试;第二次仍挂起 → 失败
		// (无数据时 httptest 服务端可能感知不到客户端断开,以测试侧 done 兜底退出)
		select {
		case <-r.Context().Done():
		case <-testDone:
		}
	}))
	defer server.Close()  // 先注册:后执行
	defer close(testDone) // 后注册:先执行,兜底放行挂起的 handler

	done := make(chan string)
	client := newFastClient(t, server.URL)
	client.readIdleTimeout = 60 * time.Millisecond
	client.SendStreaming(context.Background(), "q", nil, "u", "", Callbacks{
		OnComplete: func(string) { t.Error("must not complete") },
		OnError:    func(message string) { done <- message },
	})
	select {
	case message := <-done:
		if message != "模型流式响应超时，请稍后重试" {
			t.Fatalf("error mismatch: %s", message)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
	if got := atomic.LoadInt32(&count); got != 2 {
		t.Fatalf("expected retry on idle timeout before first event, count=%d", got)
	}
}

func TestCancelHandleReportsCancelled(t *testing.T) {
	testDone := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-testDone:
		}
	}))
	defer server.Close()  // 先注册:后执行
	defer close(testDone) // 后注册:先执行,兜底放行挂起的 handler

	done := make(chan string)
	client := newFastClient(t, server.URL)
	handle := client.SendStreaming(context.Background(), "q", nil, "u", "", Callbacks{
		OnComplete: func(string) { t.Error("must not complete") },
		OnError:    func(message string) { done <- message },
	})
	time.Sleep(30 * time.Millisecond)
	handle.Cancel()
	select {
	case message := <-done:
		if message != "模型响应超时或已取消" {
			t.Fatalf("error mismatch: %s", message)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout")
	}
}

func TestCallbacksFireAtMostOnce(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, sseLines(`data: not-json`, ``))
	}))
	defer server.Close()

	var calls int
	done := make(chan struct{})
	client := newFastClient(t, server.URL)
	client.SendStreaming(context.Background(), "q", nil, "u", "", Callbacks{
		OnComplete: func(string) { calls++; close(done) },
		OnError:    func(string string) { calls++; close(done) },
	})
	await(t, done)
	time.Sleep(50 * time.Millisecond)
	if calls != 1 {
		t.Fatalf("terminal callback must fire exactly once, got %d", calls)
	}
}

func TestKeyAndURLSuppliersUsedPerAttempt(t *testing.T) {
	var auths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		fmt.Fprint(w, sseLines(`data: {"event":"message","answer":"x"}`, ``))
	}))
	defer server.Close()

	client := New("", "")
	client.KeySupplier = func() string { return "key-rotated" }
	client.URLSupplier = func() string { return server.URL }
	client.retryBackoff = time.Millisecond
	client.convRebuildPause = time.Millisecond

	done := make(chan struct{})
	client.SendStreaming(context.Background(), "q", nil, "u", "", Callbacks{
		OnComplete: func(string) { close(done) },
		OnError:    func(string string) { t.Error("unexpected error") },
	})
	await(t, done)
	if len(auths) != 1 || auths[0] != "Bearer key-rotated" {
		t.Fatalf("supplier key not used: %v", auths)
	}
}

func TestAgentThoughtThinking(t *testing.T) {
	done := make(chan struct{})
	var thinking string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, sseLines(
			`data: {"event":"agent_thought","thought":"先看污点链","conversation_id":"c1"}`,
			``,
		))
	}))
	defer server.Close()

	client := newFastClient(t, server.URL)
	client.SendStreaming(context.Background(), "q", nil, "u", "", Callbacks{
		OnEvent:    func(event Event) { thinking += event.Thinking },
		OnComplete: func(string) { close(done) },
		OnError:    func(string string) {},
	})
	await(t, done)
	if thinking != "先看污点链" {
		t.Fatalf("agent thought mismatch: %q", thinking)
	}
}
