// scanlocal 是本地调试入口：直接以目录为 ArtifactPath 运行一次完整分析，
// 将 findings 以 JSON 打到 stdout，便于离线复现扫描结果、对比规则改动效果。
//
// 用法：
//
//	go run ./cmd/scanlocal -target /path/to/source [-rules go-sql-injection,...]
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"com.codeaudit/go-analysis-worker/internal/analyzer"
	"com.codeaudit/go-analysis-worker/internal/model"
)

func main() {
	target := flag.String("target", "", "源码目录或 zip 路径")
	rules := flag.String("rules", "", "逗号分隔的规则码；为空使用默认全部内置规则")
	timeout := flag.Int("timeout", 120, "分析超时秒数")
	flag.Parse()
	if *target == "" {
		fmt.Fprintln(os.Stderr, "missing -target")
		os.Exit(2)
	}

	request := model.AnalysisRequest{
		AnalysisRunID: fmt.Sprintf("local-%d", time.Now().UnixNano()),
		ArtifactPath:  *target,
		Language:      "go",
		AnalyzerOptions: map[string]any{
			"options": map[string]any{"timeoutSeconds": *timeout},
		},
	}
	if *rules != "" {
		var codes []string
		for _, code := range splitComma(*rules) {
			codes = append(codes, code)
		}
		request.RuleCodes = codes
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeout)*time.Second)
	defer cancel()

	result, err := analyzer.New().Analyze(ctx, request)
	if err != nil {
		fmt.Fprintln(os.Stderr, "analyze error:", err)
		os.Exit(1)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		fmt.Fprintln(os.Stderr, "encode error:", err)
		os.Exit(1)
	}
}

func splitComma(value string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(value); i++ {
		if i == len(value) || value[i] == ',' {
			if i > start {
				out = append(out, value[start:i])
			}
			start = i + 1
		}
	}
	return out
}
