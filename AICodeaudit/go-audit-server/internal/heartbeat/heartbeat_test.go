package heartbeat

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestSendOncePostsTokenAndRequiredFields(t *testing.T) {
	var gotToken string
	var body []byte
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		gotToken = r.Header.Get("X-Heartbeat-Token")
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"accepted":true,"serverTime":1,"intervalSeconds":15}`))
	}))
	defer srv.Close()

	client := New(Config{
		ServerURL:  srv.URL,
		Token:      "hb-secret",
		Interval:   15e9,
		EngineCode: "GO_DEEP",
		Port:       18085,
		Version:    "go-analysis-worker",
		Contract:   "worker-v1",
		Load: func() (int, int, int) {
			return 2, 1, 0
		},
	})
	if err := client.SendOnce(false); err != nil {
		t.Fatal(err)
	}
	if gotToken != "hb-secret" {
		t.Fatalf("token=%q", gotToken)
	}
	var payload Payload
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.EngineCode != "GO_DEEP" {
		t.Fatalf("engineCode=%s", payload.EngineCode)
	}
	if payload.BootID == "" || payload.Hostname == "" || payload.InstanceKey == "" {
		t.Fatalf("missing required fields %+v", payload)
	}
	if payload.Port != 18085 {
		t.Fatalf("port=%d", payload.Port)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits=%d", hits.Load())
	}
}

func TestEmptyURLDoesNotPost(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	client := New(Config{ServerURL: "", Token: "tok", EngineCode: "GO_DEEP", Port: 18085})
	if err := client.SendOnce(false); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 {
		t.Fatalf("unexpected POST")
	}
}

func TestStub5xxDoesNotPanic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	client := New(Config{ServerURL: srv.URL, Token: "tok", EngineCode: "GO_DEEP", Port: 18085})
	if err := client.SendOnce(false); err == nil {
		t.Fatal("expected error")
	}
}

// 心跳通道健康统计（存活监控盲区修复）：散发性失败成功即清零连续计数，
// 累计数与最近成功时间必须随 payload.meta 上报，服务端才能感知通道抖动。
func TestPayloadMetaCarriesHeartbeatHealthStats(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	client := New(Config{ServerURL: srv.URL, Token: "tok", EngineCode: "GO_DEEP", Port: 18085})

	// 两次失败（不同错误路径）→ total=2、streak=2、lastOk=0（从未成功）
	_ = client.SendOnce(false)
	_ = client.SendOnce(false)
	meta := client.BuildPayload(false).Meta
	if meta == nil || meta["hbFailsTotal"] != 2 || meta["hbFailsStreak"] != 2 || meta["hbLastOkEpochMs"] != 0 {
		t.Fatalf("failed-state meta = %#v", meta)
	}

	// 成功一次 → streak 清零、lastOk 记录、total 保留累计
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer ok.Close()
	client.cfg.ServerURL = ok.URL
	if err := client.SendOnce(false); err != nil {
		t.Fatal(err)
	}
	meta = client.BuildPayload(false).Meta
	if meta["hbFailsStreak"] != 0 || meta["hbFailsTotal"] != 2 {
		t.Fatalf("recovered-state meta = %#v", meta)
	}
	if meta["hbLastOkEpochMs"] <= 0 {
		t.Fatalf("lastOk must be recorded: %#v", meta)
	}
}
