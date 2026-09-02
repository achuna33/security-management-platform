# Security Agent Reviewer Sidecar

独立的 AI 复核服务，给主平台 `HttpSecurityAgentReviewer` 调用。它不接入 Dify，
也不要求现有主后端从 JDK 8 / Spring Boot 2 立即升级。

## 定位

- 主平台：继续负责制品解析、静态规则、台账、差异分析和漏洞运营同步。
- Sidecar：只负责复核候选漏洞，返回接受或驳回的 fingerprint。
- AI 框架：Spring AI Alibaba + DashScope，可后续扩展为多 Agent / Graph 工作流。

## 运行要求

- JDK 17+
- Maven 3.9+
- DashScope API Key：`AI_DASHSCOPE_API_KEY`，仅启用真实模型复核时需要。

Spring AI Alibaba 官方示例要求 JDK 17+，所以本服务不要并入当前 JDK 8 主后端。

## 启动

```bash
cd security-agent-reviewer
export AI_DASHSCOPE_API_KEY=your-api-key
export SECURITY_AGENT_REVIEWER_MODEL_ENABLED=true
export SECURITY_AGENT_REVIEWER_CHAT_MODEL=qwen-plus
mvn spring-boot:run
```

默认端口：`18082`。

如果本机没有 JDK 17，优先用 Docker：

```bash
cd security-agent-reviewer
cp .env.example .env
# 在 .env 中填写 AI_DASHSCOPE_API_KEY，并将 MODEL_ENABLED 改为 true
docker compose up -d --build
```

Docker 构建默认使用 `.mvn/settings.xml` 中的阿里云公共 Maven 镜像，减少 Maven Central
下载中断对首次构建的影响。

推荐默认参数：

- `SECURITY_AGENT_REVIEWER_CHAT_MODEL=qwen-plus`
- `SECURITY_AGENT_REVIEWER_TEMPERATURE=0.1`
- `SECURITY_AGENT_REVIEWER_MAX_CANDIDATES=30`
- `SECURITY_AGENT_REVIEWER_MIN_CONFIDENCE=0.75`
- `SECURITY_AGENT_REVIEWER_FAIL_OPEN=true`
- `SECURITY_AGENT_REVIEWER_INCLUDE_EVIDENCE=true`
- `SECURITY_AGENT_REVIEWER_ADMIN_TOKEN=`（生产环境必须与主平台
  `security-agent.reviewer.token` 保持一致）
- `SECURITY_AGENT_REVIEWER_MODEL_ENDPOINT=`（可选，自定义模型网关）

模型参数也可以由主平台 `Security Agent 模型` 设置页动态更新，无需重建或重启 Sidecar。
Sidecar 重启后，主平台定时协调器会重新同步已保存配置。

主平台配置：

```properties
security-agent.reviewer.enabled=true
security-agent.reviewer.endpoint=http://127.0.0.1:18082/api/security-agent/reviewer/review
security-agent.reviewer.run-mode=STATIC_AI
security-agent.reviewer.connect-timeout-ms=3000
security-agent.reviewer.read-timeout-ms=15000
security-agent.reviewer.token=请使用随机服务令牌
```

## API

```http
POST /api/security-agent/reviewer/review
Content-Type: application/json
```

运行时配置管理接口：

```http
GET  /api/security-agent/reviewer/config/status
PUT  /api/security-agent/reviewer/config
POST /api/security-agent/reviewer/config/test
Authorization: Bearer <security-agent.reviewer.token>
```

配置接口不会返回 API Key 明文。`PUT /config` 支持 `clearApiKey=true` 在模型关闭时明确清除
Sidecar 内存中的旧密钥。

响应协议与主平台 `HttpSecurityAgentReviewer` 对齐：

```json
{
  "acceptedFingerprints": ["agent:config:example"],
  "rejectedFingerprints": [],
  "capabilityGaps": [],
  "summary": "reviewed by spring-ai-alibaba sidecar"
}
```

## 本地降级

`SECURITY_AGENT_REVIEWER_MODEL_ENABLED=false` 时，服务不会调用模型，只按置信度做本地
启发式筛选，并在 `capabilityGaps` 标记“模型复核未启用”。这便于先验证主平台到 sidecar
的链路。
