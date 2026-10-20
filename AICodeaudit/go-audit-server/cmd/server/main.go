// go-audit-server 是自建 Agent 审计流程的 Go 编排服务（对应 Java 实现 backend Spring Boot 模块）。
//
// 当前范围：LLM 流式客户端、单缺陷审计会话与补码域组件。本服务不含 HTTP 补码回调：
// 按需补码由编排器在进程内直接调用 internal/supplement（历史补码回调端点与内部双跑观测端点已下线）。
// 其余组件（readiness/ensure、批量编排）按路线图逐阶段迁入。
//
// 用法:
//
//	go run ./cmd/server [-addr :8081]
//
// 配置:环境变量(大写下划线别名亦可)。补码开关的键名沿用历史遗留键(字符串值不变,保留以兼容存量配置):
//
//	AI_AUDIT_SUPPLEMENT_IN_DIFY=true                        // 历史键名 ai.audit.supplement-in-dify
//	AI_AUDIT_SUPPLEMENT_TOKEN_TTL_SECONDS=1800
//	AI_AUDIT_SUPPLEMENT_TOKEN_SECRET=<secret>
//	AI_AUDIT_SUPPLEMENT_IN_DIFY_PROJECT_IDS=12,34           // 历史键名 ai.audit.supplement-in-dify-project-ids
package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"com.codeaudit/go-audit-server/internal/api"
	"com.codeaudit/go-audit-server/internal/heartbeat"
)

func main() {
	addr := flag.String("addr", ":8081", "HTTP 监听地址")
	flag.Parse()

	server := api.NewServer()
	hb := heartbeat.New(heartbeat.FromEnv("AI_MEM", parsePort(*addr, 8081),
		"go-audit-server", "ai-audit-v1", nil))
	hb.Start()
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
		<-ch
		hb.Stop()
		os.Exit(0)
	}()

	log.Printf("go-audit-server listening on %s (HTTP 补码回调已下线,仅 /healthz)", *addr)
	if err := http.ListenAndServe(*addr, server.Handler()); err != nil {
		log.Fatal(err)
	}
}

func parsePort(addr string, fallback int) int {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		if n, err := strconv.Atoi(addr[i+1:]); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}
