// go-audit-server 是 Dify 审计流程的 Go 编排服务(对应 docs/go引擎/Go版Dify审计流程设计方案.md)。
//
// 一期范围(P4 前半):旁路补码回调端点 POST /api/ai-audit/supplement-methods,
// 契约与 Java backend 逐字段一致,Dify DSL 无需改动即可切回调目标。
// 其余组件(readiness/ensure、流式客户端、批量编排)按 P1~P3 路线图逐阶段迁入。
//
// 用法:
//
//	go run ./cmd/server [-addr :8081]
//
// 配置:环境变量(大写下划线别名亦可),如
//
//	AI_AUDIT_SUPPLEMENT_IN_DIFY=true
//	AI_AUDIT_SUPPLEMENT_TOKEN_TTL_SECONDS=1800
//	AI_AUDIT_SUPPLEMENT_TOKEN_SECRET=<secret>
//	AI_AUDIT_SUPPLEMENT_IN_DIFY_PROJECT_IDS=12,34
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
	"com.codeaudit/go-audit-server/internal/config"
	"com.codeaudit/go-audit-server/internal/heartbeat"
)

func main() {
	addr := flag.String("addr", ":8081", "HTTP 监听地址")
	flag.Parse()

	reader := config.New(nil, os.Getenv, nil)
	server := api.NewServer(reader)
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

	log.Printf("go-audit-server listening on %s (supplement callback: POST %s)",
		*addr, "/api/ai-audit/supplement-methods")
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
