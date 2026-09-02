# Security Agent Verifier Worker

独立的 Security Agent 验证执行服务。它不接入 Dify，也不调用大模型；职责是承接主平台
`VERIFY` 模式下的结构化验证任务，并在隔离的 JDK 17 进程中执行首批 V1 模板。

## 边界

- 主平台：候选发现、Verify Job/Result 持久化、项目权限、台账和回退策略。
- Verifier Worker：只读制品、执行验证模板、返回固定 Schema 的结果。
- Reviewer Sidecar：仍只负责 Spring AI Alibaba 复核，和本 Worker 分离。

## 启动

```bash
cd security-agent-verifier
mvn spring-boot:run
```

默认端口：`18084`。

主平台开启：

```properties
security-agent.verifier.enabled=true
security-agent.verifier.endpoint=http://127.0.0.1:18084
security-agent.verifier.token=
security-agent.verifier.fallback-to-static=true
```

## API

```http
GET  /worker/v1/security-agent/status
POST /worker/v1/security-agent/verify
X-Worker-Token: <optional token>
```

首批模板仍以只读静态验证为主，输出 `VERIFIED / DISPROVED / INCONCLUSIVE`。后续 V1
动态模板会在此服务内增加本地 Harness、超时、临时目录清理和输出脱敏。
