# node-analysis-worker

`NODE_SAST` 的 Node.js 扫描 worker：解析 JS/TS 源码 AST facts + 污点规则，输出 `node-facts-v1` 契约结果。

## 组成

- `src/server.js` — HTTP worker（worker-v1 端点，默认 `:18089`）
- `src/cli.js` — CLI 模式（`bin/node-analyze`），编排侧本地探测回退用
- `src/pipeline.js` — 内置规则 11 条（SQL 注入 / 命令注入 / 代码执行 / SSRF / 路径穿越 / NoSQL 注入 / 开放重定向 / 反序列化 / 原型污染 / 模板注入 / PP gadget）
- `rules/node-pp-gadgets-v1.json` — 原型污染 gadget 目录
- `src/zip.js` — 纯 Node zip 读取（零第三方运行时依赖，`typescript` 仅构建期）

## 运行

```bash
npm install
node src/server.js            # HTTP :18089
node bin/node-analyze --project <dir> --output /tmp/node-facts.json   # CLI
npm test                      # 心跳客户端单测
```

Docker：

```bash
docker compose -f docker-compose.yml -f docker-compose.node-deep.yml up -d node-analysis-worker
```

默认 `NODE_ANALYSIS_WORKER_ENABLED=true`、HTTP overlay 关（`http-enabled=false` 时编排走 CLI）、`fallback-to-compat=false`（fail-closed，见 `contracts/feature-flags.md`）。

## 引擎心跳

`ENGINE_HEARTBEAT_SERVER_URL` 为空时不启动心跳（一条日志）。compose 默认指向 `http://backend:8082`，token 与 backend `engine.registry.heartbeat-token` 相同（`ENGINE_HEARTBEAT_TOKEN`），engineCode 固定 `NODE_SAST`。`setInterval` 上报，SIGTERM 发末次心跳（`shuttingDown=true`）；心跳失败退避重试、不影响扫描。
