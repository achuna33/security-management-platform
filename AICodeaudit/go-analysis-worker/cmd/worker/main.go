package main

import (
	"log"
	"net/http"
	"os"

	"com.codeaudit/go-analysis-worker/internal/analyzer"
	"com.codeaudit/go-analysis-worker/internal/server"
)

func main() {
	addr := getenv("GO_ANALYSIS_WORKER_ADDR", ":18085")
	srv := server.New(analyzer.New())
	log.Printf("go-analysis-worker listening on %s", addr)
	if err := http.ListenAndServe(addr, srv.Routes()); err != nil {
		log.Fatal(err)
	}
}

func getenv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
