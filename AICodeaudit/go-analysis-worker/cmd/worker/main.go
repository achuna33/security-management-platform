package main

import (
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"com.codeaudit/go-analysis-worker/internal/analyzer"
	"com.codeaudit/go-analysis-worker/internal/heartbeat"
	"com.codeaudit/go-analysis-worker/internal/server"
)

func main() {
	addr := getenv("GO_ANALYSIS_WORKER_ADDR", ":18085")
	srv := server.New(analyzer.New())
	hb := heartbeat.New(heartbeat.FromEnv("GO_DEEP", parsePort(addr, 18085),
		"go-analysis-worker", "worker-v1", srv.LoadSnapshot))
	hb.Start()
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
		<-ch
		hb.Stop()
		os.Exit(0)
	}()
	log.Printf("go-analysis-worker listening on %s", addr)
	if err := http.ListenAndServe(addr, srv.Routes()); err != nil {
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

func getenv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
