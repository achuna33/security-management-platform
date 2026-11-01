# python-analysis-worker（PYTHON_SAST）

Python 语言的 SAST 扫描节点：**纯 Python 标准库（`ast` 模块）自研污点引擎，零第三方依赖**，与
go-analysis-worker（go/ast）、node-analysis-worker（TS Compiler API）同构。CLI 与 HTTP（worker-v1
契约）双承载，默认端口 **18090**（18083-18089 已被 java/verifier/go/ai/php/csharp/node 占用）。

## 检测能力（基线 14 条规则）

| 规则码 | 类型 | 级别 |
|---|---|---|
| python-sql-injection-raw-execute | SQL 注入（DB-API execute 拼接） | high |
| python-sql-injection-sqlalchemy-text | SQL 注入（SQLAlchemy text） | high |
| python-command-injection | 命令注入（subprocess/os.system） | critical |
| python-code-execution | eval/exec 动态执行 | critical |
| python-path-traversal | 路径穿越 | high |
| python-pickle-deserialization | pickle/shelve 反序列化 | critical |
| python-yaml-deserialization | yaml.load 非 SafeLoader | high |
| python-ssrf | requests/urllib/httpx SSRF | high |
| python-xss-template | Markup/mark_safe/render_template_string XSS | high |
| python-xxe | XML 外部实体注入 | high |
| python-open-redirect | 开放重定向 | medium |
| python-hardcoded-secret | 硬编码密钥（模式） | medium |
| python-weak-crypto | MD5/SHA1（模式） | medium |
| python-debug-enabled | Flask/Django 调试模式（模式） | medium |

污点源覆盖 **Flask / Django / FastAPI(starlette)** 三框架请求面（`request.args/form/values/json/
data/files/cookies/headers`、`request.GET/POST/body`、`request.query_params` 等）与 `sys.argv`。

判定分级（与其他 worker 同刻度）：污点链确认 **PROVEN(1.0)**；高危无污形态（shell=True、
eval 非常量、非 SafeLoader yaml、反序列化点）降级 **CANDIDATE(0.45)**。

免报语义：`execute(sql, params)` 参数化模板、`int()/float()` 强转、`secure_filename`、
`html.escape`、`Markup.escape`、`shlex.quote`、`os.path.basename`、`yaml.SafeLoader`、
`usedforsecurity=False`、`if x in <常量集合>` 白名单守卫。

## 快速使用

```bash
# CLI（facts JSON 落盘）
python3 bin/python-analyze --project /path/to/project --output /tmp/facts.json \
  [--enabled-rules python-ssrf,python-code-execution] [--changed-files a.py] [--max-call-depth 8]

# HTTP 服务（worker-v1）
python3 bin/python-analyze --serve --port 18090
PYTHON_WORKER_TOKEN=... python3 bin/python-analyze --serve   # 默认 18090

# 单测
python3 -m unittest discover -s tests
```

## HTTP 端点（worker-v1，对齐 node-analysis-worker）

- `GET /healthz` / `GET /metrics`（Prometheus 文本）
- `GET /worker/v1/capabilities`（含 auditDialect 机器契约与 ast.dump/symbol.at 能力位）
- `POST /worker/v1/analysis-runs` → 202 `{analysisRunId, state:"QUEUED", engine:"PYTHON_SAST"}`
  （并发 2 / 队列 64，满载 409 `SCAN_RESOURCE_BUSY`）
- `GET /worker/v1/analysis-runs/{id}` / `/{id}/result` / `POST /{id}/cancel` / `GET /{id}/logs?tail=`
  （logs 端点 fail-closed：未配置 token 一律 401）
- **Inspect SPI（同步，独立并发闸 4）**：
  - `POST /worker/v1/ast-dump` `{entryName, sourceText, mode?: compact|annotated}` →
    `{astText, parseError, truncated}`（语法错误 200 带内，对齐 go-analysis-worker）
  - `POST /worker/v1/symbol-at` `{entryName, sourceText, offset(utf-8 字节)}` →
    `{found, kind, name, base, declLine}`（未命中 found=false 带内）

鉴权：`X-Worker-Token`（常量时间比较）。心跳：`ENGINE_HEARTBEAT_SERVER_URL/TOKEN/
INTERVAL_SECONDS`（heartbeat-v1，engineCode=PYTHON_SAST）。

## facts 信封（python-facts-v1）

```json
{
  "schemaVersion": "python-facts-v1",
  "project": {"language": "python", "framework": "FLASK|DJANGO|FASTAPI|UNKNOWN", "parser": "python-ast"},
  "symbols": [{"kind": "function", "name", "logicalId": "python:<rel>#<func>", "file", "startLine", "signature"}],
  "routes": [{"method", "path", "handlerLogicalId"}],
  "calls": [{"callerLogicalId", "calleeLogicalId", "kind", "line", "file", "calleeText"}],
  "findings": [{"ruleCode", "type", "severity", "file", "line", "verdict", "confidence",
                 "methodName", "message", "fix", "trace": [{kind,file,line,logicalId,expr}],
                 "chains", "sanitizers", "sourceKind", "sourceCategory", "scoreBreakdown"}],
  "parseErrors": [{"file", "message"}]
}
```

## 部署

`docker-compose.python-deep.yml` overlay（叠加即开启 HTTP 主链路，撤掉即回退 CLI）：

```bash
docker compose -f docker-compose.yml -f docker-compose.python-deep.yml up -d
```

主控配置段：`analysis.python.worker.*`（见 `backend/src/main/resources/application.properties`）。

## 引擎实现说明（src/taint/engine.py）

两轮分析（对齐 node worker 的两遍模式）：

1. **round1 参数污摘要**——每个函数以"参数独立污点标记"跑一遍，记录参数可触达的 sink
   （`param_sinks`）与返回值污点来源（参数污 / 直接框架源）。
2. **round2 真实污点**——flask/django/fastapi request 单例源 + 模块级污点变量驱动；
   本地函数调用按摘要传播：实参污点触发被调函数内 sink（过程间 PROVEN，trace 含
   source→调用点传播帧→sink 帧）、返回污点继承。触达 sink 的链路必然携带真实源。

分析深度：函数内数据流（赋值/拼接/f-string/下标/with/for/分支合流）+ 同文件过程间
（深度帽 `--max-call-depth`，默认 8）。跨文件调用链由主控 Neo4j 调用图（calls facts）承载。
