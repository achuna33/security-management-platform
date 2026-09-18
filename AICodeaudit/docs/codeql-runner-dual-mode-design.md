# CodeQL `docker/local` 双模切换实现方案

## 目标

- 在不改动前端和核心业务入口（`/api/sast-rules/auto-audit`）的前提下，支持 CodeQL 执行器在 `docker` 与 `local` 两种模式切换。
- 保持现有 `CodeQlEngine` 主流程（解压 -> 建库 -> 升级 -> 分析 -> SARIF -> 映射 -> 落库）不变，只替换“命令执行层”。
- 提供可回滚、可观测、可验证的切换机制。

## 现状约束

- 当前 `CodeQlCliRunner` 内部直接拼接并执行 `docker run`，业务层默认依赖 Docker。
- `CodeQlEngine` 已使用 `CodeQlCliRunner` 提供的方法（解析上传包、解压、建库、升级、分析）。
- `application.properties` 已有 `codeql.docker.*` 相关配置。

## 设计原则

- **单一职责**：业务流程只关心“执行 CodeQL 阶段命令”，不关心底层是 Docker 还是本机 CLI。
- **开闭原则**：新增 `local` 实现，不改动上层业务调用点。
- **默认安全**：默认仍为 `docker`，避免现网行为突变。
- **可回滚**：切回 `docker` 只需改配置并重启服务。

## 总体方案

### 1) 抽象执行器接口

新增接口（建议命名）：

- `CodeQlRunner`（接口）
  - `Path resolveUploadedArchive(ProjectConfigDTO config)`
  - `void extractUploadedArchive(Path archive, Path srcDir)`
  - `void runDatabaseCreate(Path srcDir, Path resultsDir)`
  - `void runDatabaseUpgrade(Path srcDir, Path resultsDir)`
  - `void runDatabaseAnalyze(Path srcDir, Path resultsDir)`

### 2) 两个实现类

- `DockerCodeQlRunner`：复用现有 `CodeQlCliRunner` 的 Docker 逻辑。
- `LocalCodeQlRunner`：调用本机 `codeql` 可执行文件。

### 3) 运行时选择器（Spring 注入）

方式二选一，推荐第二种：

- 方式 A：`@ConditionalOnProperty` 按配置注入唯一 Bean。
- 方式 B（推荐）：`CodeQlRunnerSelector` 内部根据 `codeql.runner.mode` 选择 runner，并记录启动日志。

推荐配置键：

- `codeql.runner.mode=docker`（默认）
- `codeql.cli.path=/usr/local/bin/codeql`（仅 local 模式需要）

### 4) 业务层改动

- `CodeQlEngine` 依赖从 `CodeQlCliRunner` 改为 `CodeQlRunner`。
- 其余流程保持不变，最小化改动范围。

## 配置设计

在 `backend/src/main/resources/application.properties` 增加：

```properties
# CodeQL runner mode: docker | local
codeql.runner.mode=docker

# local mode only
codeql.cli.path=/usr/local/bin/codeql
```

说明：

- 当 `mode=docker` 时，沿用 `codeql.docker.*` 配置。
- 当 `mode=local` 时，忽略 Docker 镜像配置，改用本机命令。

## 本机模式命令映射

将原 Docker 中的 CLI 参数，映射为本机命令：

- 建库  
  `codeql database create --language=<lang> <dbDir> -s <srcDir>`
- 升级  
  `codeql database upgrade <dbDir>`
- 分析  
  `codeql database analyze <dbDir> --format=sarifv2 --output=<resultsDir>/issues.sarif <suite>`

其中：

- `<lang>` 对应 `codeql.language`
- `<suite>` 默认 `<lang>-security-and-quality.qls`
- `<dbDir>` 可继续使用 `resultsDir/source_db`

## 代码改造清单

### Phase 1: 抽象与迁移

- 新增 `CodeQlRunner` 接口。
- 把现有 `CodeQlCliRunner` 重命名为 `DockerCodeQlRunner`（或保留类名但实现接口）。
- 新增 `LocalCodeQlRunner`，实现同接口。
- 新增 `CodeQlRunnerConfig`（或 `CodeQlRunnerSelector`）做 Bean 选择。
- 修改 `CodeQlEngine` 构造注入类型为 `CodeQlRunner`。

### Phase 2: 日志与错误码增强

- 启动时记录：`CodeQL runner mode=...`
- 每个阶段记录：`runnerMode, stage, commandType, durationMs`
- 失败区分：
  - `RUNNER_NOT_FOUND`（本机 binary 不存在）
  - `RUNNER_EXEC_TIMEOUT`
  - `RUNNER_EXEC_FAILED`

### Phase 3: 文档与运维

- 更新部署文档：local 模式依赖安装方式、PATH、权限要求。
- 增加切换 SOP：改配置 -> 重启 -> 健康检查 -> 触发测试扫描。

## 运维前置要求（local 模式）

- 服务器已安装 CodeQL CLI，并且 `codeql --version` 可执行。
- 运行用户对扫描工作目录有读写权限。
- 目标机器具备扫描所需 CPU/内存，避免与主服务抢占。
- 明确版本策略（固定 CLI 版本，避免自动漂移）。

## 验证清单

### 用例 A：Docker 模式回归

- `codeql.runner.mode=docker`
- 触发自动化审计，确认完整链路成功。
- 校验日志包含 `runnerMode=docker`。

### 用例 B：Local 模式切换

- `codeql.runner.mode=local`
- `codeql.cli.path` 指向有效可执行文件。
- 触发自动化审计，确认 `issues.sarif` 生成并成功落库。
- 校验日志包含 `runnerMode=local`。

### 用例 C：异常场景

- local 模式配置错误路径，预期返回明确错误信息。
- 扫描超时场景，预期任务失败并给出超时原因。

## 回滚方案

- 将 `codeql.runner.mode` 改回 `docker`。
- 重启后端服务。
- 运行一条验证扫描确认恢复。

## 风险与规避

- **风险：环境不一致**（local 模式）  
  规避：固定 CLI 版本并做启动自检。
- **风险：资源争用**（与应用同机）  
  规避：限制并发、设置 CPU/内存配额或独立扫描节点。
- **风险：切换后行为偏差**  
  规避：双模式冒烟测试 + 日志统一字段对比。

## 建议实施顺序

1. 先完成接口抽象和 Docker 实现迁移（不改变行为）。
2. 再引入 local 实现并在测试环境灰度验证。
3. 最后补齐超时、错误码、启动自检和文档。

---

该方案可保证“最小改动上线”：业务层几乎无感，执行层可配置切换，且可快速回滚。
