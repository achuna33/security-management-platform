// supplement-check 是补码域的本地对拍入口(对齐 go-analysis-worker cmd/scanlocal 惯例):
// 以 zip 代码包 + 可选调用链帧 JSON 为输入,离线跑一遍 MethodService.Resolve,
// findings JSON 打到 stdout,便于与 Java 侧 SupplementMethodService 行为比对。
//
// 用法:
//
//	go run ./cmd/supplement-check -target project.zip "hint1" "hint2" ...
//	go run ./cmd/supplement-check -target project.zip -frames frames.json -project-id 7 < hints.txt
//
// frames.json 形态(与调用链帧字段对应,全部可选除 logicalSignature):
//
//	[{"logicalSignature":"go:mod/pkg#Recv.M func(...)","className":"","methodName":"M",
//	  "file":"pkg/a.go","line":"12","role":"SINK","methodBlock":""}]
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"com.codeaudit/go-audit-server/internal/auditcore"
	"com.codeaudit/go-audit-server/internal/supplement"
)

type frameJSON struct {
	LogicalSignature    string `json:"logicalSignature"`
	NormalizedSignature string `json:"normalizedSignature"`
	ClassName           string `json:"className"`
	MethodName          string `json:"methodName"`
	File                string `json:"file"`
	Line                string `json:"line"`
	Role                string `json:"role"`
	MethodBlock         string `json:"methodBlock"`
}

func main() {
	target := flag.String("target", "", "代码包 zip 路径")
	framesPath := flag.String("frames", "", "调用链帧 JSON 文件(可选)")
	projectID := flag.Int64("project-id", 0, "项目 ID(仅参与请求上下文)")
	flag.Parse()
	hints := flag.Args()
	if *target == "" || len(hints) == 0 {
		fmt.Fprintln(os.Stderr, "usage: supplement-check -target project.zip [-frames frames.json] hint...")
		os.Exit(2)
	}

	var archive auditcore.Archive
	if opened, err := auditcore.OpenZipArchive(*target); err == nil {
		archive = opened
		defer opened.Close()
	} else {
		fmt.Fprintf(os.Stderr, "open archive %s: %v\n", *target, err)
		os.Exit(1)
	}

	ctx := &auditcore.AuditContext{}
	if *framesPath != "" {
		raw, err := io.ReadAll(mustOpen(*framesPath))
		if err != nil {
			fatal(err)
		}
		var frames []frameJSON
		if err := json.Unmarshal(raw, &frames); err != nil {
			fatal(err)
		}
		for _, f := range frames {
			ctx.ChainFrames = append(ctx.ChainFrames, &auditcore.CallChainFrame{
				LogicalSignature:    f.LogicalSignature,
				NormalizedSignature: f.NormalizedSignature,
				ClassName:           f.ClassName,
				MethodName:          f.MethodName,
				File:                f.File,
				Line:                f.Line,
				Role:                auditcore.FrameRole(f.Role),
				MethodBlock:         f.MethodBlock,
			})
		}
	}
	ctx.Language = auditcore.DetectLanguage(ctx.ChainFrames, "", os.Getenv("PROJECT_LANGUAGE"))
	// 帧缺失时(纯归档回退对拍)按 hint 前缀推断语言,保证补码围栏正确
	if ctx.Language == "" {
		for _, hint := range hints {
			switch {
			case auditcore.IsGoHint(hint):
				ctx.Language = auditcore.LangGo
			case auditcore.IsPhpHint(hint):
				ctx.Language = auditcore.LangPHP
			}
			if ctx.Language != "" {
				break
			}
		}
	}

	result := supplement.NewMethodService().Resolve(ctx, archive,
		auditcore.ArchiveMethodBlockSource{},
		&supplement.Request{
			ProjectID:        *projectID,
			RequestedMethods: hints,
		})

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(result); err != nil {
		fatal(err)
	}
}

func mustOpen(path string) *os.File {
	file, err := os.Open(path)
	if err != nil {
		fatal(err)
	}
	return file
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "supplement-check:", err)
	os.Exit(1)
}
