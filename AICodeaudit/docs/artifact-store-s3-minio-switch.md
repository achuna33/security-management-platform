# 制品存储 S3/MinIO 切换（微服务改造 M1 存储里程碑）

> 落地日期：2026-09-11（分支 feature/microservice-m0）
> 关联：`ArtifactStore` M0 抽象注释中预留的「M1 增加 S3/MinIO 实现」；《审计节点集群部署方案》§5.3

## 1. 结论

上传制品（zip/jar/war 包）的持久真身切换为 **MinIO/S3 对象存储**；本地 `uploads/` 目录降级为
**物化缓存**（materialized cache）：写入「写穿」（对象存储 + 本地缓存同时持有），读取优先本地缓存、
缓存缺失自动从对象存储回源物化。本地磁盘可清理，制品不丢。

## 2. 形态与键布局

- 桶：`aicodeaudit-artifacts`（与补码内容库 `aicodeudit-derived` 分离）
- 键：`artifacts/<uuid>.<ext>`（前缀可配 `artifact-store.s3.key-prefix`），**与本地缓存布局
  （`uploads/<uuid>.<ext>`）一一对应**，`file_info.file_uuid` / `project_configs.file_uuid`
  语义零变化。
- 键名迁往 `artifacts/{tenant}/{project}/{sha256}/...` 的结构化布局涉及 file_uuid 数据模型迁移，
  推迟到 M2。

## 3. 配置与切换 / 回滚

`application.properties` 默认 `artifact-store.backend=local`（零行为差异）；切换在
`config/application-local.properties`（或部署环境对应配置）：

```properties
artifact-store.backend=s3
artifact-store.s3.endpoint=http://localhost:9000
artifact-store.s3.bucket=aicodeaudit-artifacts
artifact-store.s3.key-prefix=artifacts/
artifact-store.s3.access-key=***
artifact-store.s3.secret-key=***
```

- 启动时 `EventBusConfig` 按 `artifact-store.backend` 装配实现并探测桶可达性（不可达仅 WARN，
  不阻断启动；运行期 PUT 失败显式抛错，**不会静默退回本地**——MinIO 是真身）。
- **回滚** = `artifact-store.backend=local` + 重启。切换前已入 MinIO 的制品在回滚后需手动取回
  （`mc cp`），本地缓存命中的制品不受影响。

## 4. 写入方 / 读取方接线

| 路径 | 改动 |
|---|---|
| `POST /api/files/upload`（FileUploadController） | 已有 `ArtifactStore.openOutputStream`（M0）；失败清理改经 `store.delete`（双向清理） |
| CI ingest（ScanArtifactIngestService） | `Files.newOutputStream` → `store.openOutputStream`；失败清理经 `store.delete` |
| Git 打包（GitSourceServiceImpl#zipDirectory） | 同上 |
| 读端点（jar-structure / jar-file-content / go-definition 等） | `resolveUploadPath` 保留 `UploadPathSecurity` 校验，最终解析经 `store.toLocalPath` 物化桥 |
| 其余本地读点（扫描管线、归档解档等） | **零改动**——写穿保证缓存热度；缓存被清后由读端点物化桥恢复 |

## 5. 语义与护栏

- `S3ArtifactStore.openOutputStream`：spool 落本地 + 同步 SHA-256，close 时流式 PUT（实际哈希签名），
  成功后 spool 转正为缓存；PUT 失败抛 IOException 且不落缓存。
- `toLocalPath(key)`：缓存命中直返；缺失先回源物化（临时文件原子转正）；远端亦缺失返回目标路径
  由调用方判存在（写意图兼容）。
- `delete(key)`：本地缓存 + 对象存储双向清理；对象侧失败仅记日志（孤儿对象交由桶生命周期策略）。
- 穿越防护与 `LocalArtifactStore` 同一套规则（相对 key、拒绝对对路径/NUL/越界）。

## 6. 验证记录（2026-09-11，本机 dev）

1. 单元测试：`S3ArtifactStoreTest`（fake S3，9 例：写穿/物化/双删/URI 往返/穿越/PUT 失败传播）；
   backend-common 53、backend-scan-orch 250、backend 1566 全绿。
2. 重启后 `ArtifactStore backend=s3 bucket=aicodeaudit-artifacts` 生效，桶探测通过。
3. 手动上传（projectId=52）→ 对象入 MinIO（sha256 与本地逐字节一致），本地缓存同在。
4. 绑定配置后 `jar-structure` 200；**删除本地缓存后再次请求 200**（自动从 MinIO 物化，哈希一致）。
5. CI ingest（taskId=179）全链路：制品入 MinIO → 扫描管线 completed（92 漏洞，与本地存储时代结果一致）。
6. 切换前的存量本地制品（如 `85dec7cc….zip`）读取不受影响。

## 7. 已知边界（后续跟进）

- 项目删除/存储清理服务仅清本地缓存，MinIO 侧孤儿对象由桶生命周期策略兜底（M2 补 `store.delete` 全量接线）。
- 上传制品与补码内容库正文（`ai.audit.code-store-blob-*`，独立 object 后端）是两套存储配置，互不影响。
- 多节点共享场景（M1 拆分 scan-orchestrator 独立部署后）依赖物化桥回源，单制品首次读取有下载延迟。
