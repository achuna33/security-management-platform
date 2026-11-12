package heartbeat

import (
	"bytes"
	"encoding/json"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Config struct {
	ServerURL string
	Token     string
	// InstanceSecret 安装命令接入的实例密钥（ADR-8）：服务端绑定后必须随心跳携带，
	// 防伪造心跳冒充已安装实例劫持任务路由。静态部署（compose）不设置，行为不变。
	InstanceSecret string
	Interval       time.Duration
	EngineCode     string
	Port           int
	Version        string
	Contract       string
	Load           func() (maxConcurrency, activeRuns, queueDepth int)
}

type Payload struct {
	EngineCode      string `json:"engineCode"`
	InstanceKey     string `json:"instanceKey"`
	BootID          string `json:"bootId"`
	Hostname        string `json:"hostname"`
	Port            int    `json:"port"`
	EngineVersion   string `json:"engineVersion,omitempty"`
	ContractVersion string `json:"contractVersion,omitempty"`
	AdvertisedURL   string `json:"advertisedUrl,omitempty"`
	MaxConcurrency  int    `json:"maxConcurrency"`
	ActiveRuns      int    `json:"activeRuns"`
	QueueDepth      int    `json:"queueDepth"`
	ShuttingDown    bool   `json:"shuttingDown"`
	// Meta 心跳通道健康统计（契约预留字段，≤8 键）：hbFailsStreak=当前连续失败、
	// hbFailsTotal=进程启动以来累计失败、hbLastOkEpochMs=最近一次成功毫秒时间戳
	//（0=从未成功）。散发性失败每次成功即清零连续计数，服务端若只见心跳是否
	// 到达，永远感知不到通道抖动——统计随心跳捎带，消除该盲区。
	Meta map[string]int64 `json:"meta,omitempty"`
}

type Client struct {
	cfg      Config
	bootID   string
	hostname string
	fails    atomic.Int32
	total    atomic.Int32
	lastOK   atomic.Int64
	stop     chan struct{}
	loopWG   sync.WaitGroup
	http     *http.Client
}

func FromEnv(engineCode string, port int, version, contract string, load func() (int, int, int)) Config {
	interval := 15 * time.Second
	if v := os.Getenv("ENGINE_HEARTBEAT_INTERVAL_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			interval = time.Duration(n) * time.Second
		}
	}
	return Config{
		ServerURL:      strings.TrimSpace(os.Getenv("ENGINE_HEARTBEAT_SERVER_URL")),
		Token:          os.Getenv("ENGINE_HEARTBEAT_TOKEN"),
		InstanceSecret: os.Getenv("ENGINE_HEARTBEAT_INSTANCE_SECRET"),
		Interval:       interval,
		EngineCode:     engineCode,
		Port:           port,
		Version:        version,
		Contract:       contract,
		Load:           load,
	}
}

func New(cfg Config) *Client {
	host, _ := os.Hostname()
	if addrs, err := net.InterfaceAddrs(); err == nil && host == "" && len(addrs) > 0 {
		host = addrs[0].String()
	}
	if host == "" {
		host = "worker"
	}
	return &Client{
		cfg:      cfg,
		bootID:   strconv.FormatInt(time.Now().UnixNano(), 16),
		hostname: host,
		stop:     make(chan struct{}),
		http:     &http.Client{Timeout: 5 * time.Second},
	}
}

func (c *Client) Start() {
	if strings.TrimSpace(c.cfg.ServerURL) == "" {
		log.Printf("ENGINE_HEARTBEAT_SERVER_URL empty; heartbeat client not started")
		return
	}
	c.loopWG.Add(1)
	go c.loop()
}

// Stop 先等循环退出（含 in-flight 的 normal 心跳落地）再发末次心跳：
// 若 shutdown 心跳先于 in-flight normal 心跳到达，服务端会把它翻回 ONLINE
// （RESUMED），进程退出后被误判 HEARTBEAT_TIMEOUT 红牌并触发 critical 告警。
func (c *Client) Stop() {
	select {
	case <-c.stop:
	default:
		close(c.stop)
	}
	c.loopWG.Wait()
	_ = c.SendOnce(true)
}

func (c *Client) SendOnce(shuttingDown bool) error {
	if strings.TrimSpace(c.cfg.ServerURL) == "" {
		return nil
	}
	payload := c.BuildPayload(shuttingDown)
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	url := strings.TrimRight(c.cfg.ServerURL, "/") + "/internal/engine-heartbeat"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		c.recordFail(err.Error())
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.Token != "" {
		req.Header.Set("X-Heartbeat-Token", c.cfg.Token)
	}
	if c.cfg.InstanceSecret != "" {
		req.Header.Set("X-Heartbeat-Instance-Secret", c.cfg.InstanceSecret)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.recordFail(err.Error())
		return err
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		c.recordFail("HTTP " + resp.Status)
		return errHTTP(resp.StatusCode)
	}
	c.fails.Store(0)
	c.lastOK.Store(time.Now().UnixMilli())
	return nil
}

func (c *Client) BuildPayload(shuttingDown bool) Payload {
	maxC, active, queue := 0, 0, 0
	if c.cfg.Load != nil {
		maxC, active, queue = c.cfg.Load()
	}
	port := c.cfg.Port
	return Payload{
		EngineCode:      c.cfg.EngineCode,
		InstanceKey:     c.hostname + ":" + strconv.Itoa(port),
		BootID:          c.bootID,
		Hostname:        c.hostname,
		Port:            port,
		EngineVersion:   c.cfg.Version,
		ContractVersion: c.cfg.Contract,
		AdvertisedURL:   "http://" + c.hostname + ":" + strconv.Itoa(port),
		MaxConcurrency:  maxC,
		ActiveRuns:      active,
		QueueDepth:      queue,
		ShuttingDown:    shuttingDown,
		Meta: map[string]int64{
			"hbFailsStreak":   int64(c.fails.Load()),
			"hbFailsTotal":    int64(c.total.Load()),
			"hbLastOkEpochMs": c.lastOK.Load(),
		},
	}
}

func (c *Client) loop() {
	defer c.loopWG.Done()
	for {
		_ = c.SendOnce(false)
		delay := c.nextDelay()
		timer := time.NewTimer(delay)
		select {
		case <-c.stop:
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (c *Client) nextDelay() time.Duration {
	base := c.cfg.Interval
	if base <= 0 {
		base = 15 * time.Second
	}
	fails := c.fails.Load()
	if fails > 0 {
		backoff := base * time.Duration(1<<min32(fails, 3))
		if backoff > 60*time.Second {
			backoff = 60 * time.Second
		}
		return backoff
	}
	jitter := 0.8 + rand.Float64()*0.4
	return time.Duration(float64(base) * jitter)
}

func (c *Client) recordFail(msg string) {
	n := c.fails.Add(1)
	total := c.total.Add(1)
	if n == 1 || n%10 == 0 {
		log.Printf("engine heartbeat failed (streak=%d total=%d lastOk=%s) %s",
			n, total, c.lastOKText(), msg)
	}
}

func (c *Client) lastOKText() string {
	ms := c.lastOK.Load()
	if ms == 0 {
		return "never"
	}
	return time.Since(time.UnixMilli(ms)).Truncate(time.Second).String() + " ago"
}

type httpError int

func errHTTP(code int) error { return httpError(code) }

func (e httpError) Error() string { return "http " + strconv.Itoa(int(e)) }

func min32(v int32, cap int32) int32 {
	if v > cap {
		return cap
	}
	return v
}
