# cpp-analysis-worker（CPP_SAST）

C/C++ 静态分析 worker：tree-sitter 容错解析 + 两轮过程间污点（对齐 python-analysis-worker
深度基线），产出 `cpp-facts-v1` 信封。设计文档：`docs/cpp-sast-engine-design.md`。

- 引擎码 `CPP_SAST`，HTTP `:18091`，契约 worker-v1（`contracts/worker-v1/api.md`）
- 单引擎覆盖 C 与 C++（`.c/.h/.cc/.cpp/.cxx/.hpp/.hh/.hxx`，facts 以 `dialectMix` 区分）
- 14 条内置规则（命令注入/格式化字符串/缓冲区溢出/受控拷贝长度/无界 scanf/路径穿越/
  SQL 注入/UAF/受控分配/不安全临时文件/不安全随机/弱加密/硬编码密钥/禁用 API）
- verdict 刻度钉死 `contracts/worker-v1/confidence-scale-v1.json`；
  sourceKind/basePercent 钉死 `contracts/source-taxonomy-v1`

## 运行

```bash
# 安装依赖（本地/CLI 回退路径）
pip install -r requirements.txt

# CLI：分析制品（目录或 zip）→ facts.json（退出码 0=成功 2=运行错误）
bin/cpp-analyze --project <dir-or-zip> --output facts.json

# HTTP 服务（主控推送模式）
bin/cpp-analyze --serve --port 18091 --token "$CPP_WORKER_TOKEN"
```

环境变量：`CPP_WORKER_TOKEN`（X-Worker-Token 鉴权；未配置时 /logs fail-closed 401）、
`ENGINE_HEARTBEAT_SERVER_URL`/`ENGINE_HEARTBEAT_TOKEN`/`ENGINE_HEARTBEAT_INTERVAL_SECONDS`
（心跳，15s±20% jitter）。

## 测试

```bash
python3 -m unittest discover -s tests
```

门禁：14 规则 fixtures 全命中、`safe.c` 零误报、PROVEN confidence=1.0 且 trace
source→sink 完整、taxonomy/confidence 契约对拍。

## 已知限制（M0）

- 宏不展开（宏调用按调用表达式处理；宏常量污点缺失降 CANDIDATE）
- 指针字段不敏感（`s.f` 污则 `s` 整体污）、指针算术保守近似
- 函数指针/虚调用 callee 为 UNKNOWN 边；跨文件污点由主控 Neo4j 调用图回填
- Inspect SPI（ast-dump/symbol-at）与 eval 评测集 M1 落地
