# go-analysis-worker

`GO_DEEP` 的 Go 扫描 worker：Go 源码 AST facts、符号导航与深度污点分析（taint-v2，五档 verdict：SANITIZED / INCONCLUSIVE / NOT_REACHABLE + 断因枚举）。

## 组成

- `cmd/worker` — HTTP worker（worker-v1 端点，默认 `GO_ANALYSIS_WORKER_ADDR=:18085`）
- `cmd/scanlocal` — 本地 CLI（单项目分析调试）
- `internal/analyzer` — 分析主体（AST → facts → 规则/污点）
- `internal/symbolnav` — 符号导航服务（跳转/定义查找）
- `internal/heartbeat` — 引擎心跳客户端

## 运行

```bash
go build ./cmd/worker && ./worker                              # HTTP :18085
go run ./cmd/scanlocal -target <dir|zip> [-rules r1,r2] [-timeout 120]  # CLI 调试
```

Docker：

```bash
docker compose -f docker-compose.yml up -d go-analysis-worker
```

单体 backend 默认 `analysis.go-deep.worker.enabled=true`；独立 scan-orch 进程属性默认 false，需环境变量显式开启（见 `contracts/feature-flags.md`）。能力口径为 `AST_HEURISTIC`：无 go/types/SSA/指针/字段敏感分析（GO-003），capabilities 如实上报。

## 引擎心跳

`ENGINE_HEARTBEAT_SERVER_URL` 为空时不启动心跳（一条日志）。compose 默认指向 `http://backend:8082`，token 与 backend `engine.registry.heartbeat-token` 相同（`ENGINE_HEARTBEAT_TOKEN`），engineCode 固定 `GO_DEEP`。goroutine ticker 上报；SIGINT/SIGTERM 发末次心跳（`shuttingDown=true`）；失败退避重试（封顶 60s）、不影响扫描。
