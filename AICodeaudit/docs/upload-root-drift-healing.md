# 上传根漂移自愈（upload root pinning & healing）

## 问题

`uploadFilePath` 历史默认 `${user.dir}/uploads/`，**随进程启动目录漂移**：

- 从 `backend/` 目录启动（如 IDE）→ 制品落在 `backend/uploads/`；
- 从仓库根启动（如 `java -jar backend/target/...jar`）→ 规范根变为仓库根 `uploads/`；
- 数据库（file_info / project_config）记录的 uuid 仍在，但磁盘文件在"另一个 uploads"里，
  读路径 `Files.exists()` 失败 → `/api/files/jar-structure` 等接口 400 `"Jar file not found"`。

## 方案（三层防线）

### 1. 钉死规范根（不再漂移）

`uploadFilePath` 默认改为 `${user.home}/.aicodeaudit/uploads/`（环境变量 `UPLOAD_FILE_PATH`
可覆盖；Docker 由 compose 注入 `/app/uploads/`，不受影响）。单体（backend）与
scan-orchestrator（backend-scan-orch-app）两处配置同口径，EventBusConfig 中
ArtifactStore 装配的兜底默认值一并对齐。

### 2. 读路径回源自愈（UploadPathHealingService）

`FileUploadController.resolveUploadPath` 委托 `UploadPathHealingService.resolve(filename)`：

1. 安全解析（穿越防护）+ ArtifactStore 物化桥，得到规范路径——与旧逻辑完全一致；
2. 规范根命中 → 直接返回，零额外开销；
3. 缺失 → 按序回源：**file_info 落库的原始绝对路径**（文件名必须与请求一致，防台账
   被篡改指向任意系统文件）→ legacy 候选目录（`uploadFilePathLegacyCandidates` 显式
   配置 + 自动纳入历史默认根 `${user.dir}/uploads`）；
4. 命中后经 `ArtifactMigrationUtils` 迁入规范根：local 后端同卷原子 move（瞬时），
   跨卷降级 copy+校验+rename；s3 后端经 openOutputStream 写穿（对象存储为真身）；
5. 全部候选缺失 → 返回不存在的规范路径，接口保持既有 400 语义。

并发迁移按文件名加锁去重；S3 模式下 `toLocalPath` 自带的"缓存缺失自动从对象存储
物化"仍然先行，本地 legacy 回源只补远端也没有的场景。

### 3. 启动迁移（UploadRootStartupMigrator）

ApplicationReady 后异步执行，**以 file_info 台账行为准**（row-driven）：

- 只迁移有台账记录的制品，不扫描猜测目录、不触碰 git 源缓存等非台账目录；
- 逐行调用 healing 服务回源迁入，成功后把 file_path 回写为规范路径；
- 启动日志输出规范根、存储后端、legacy 候选与迁移汇总（迁入数/字节数/仍缺失数）；
- 失败仅记日志，不阻断启动。灰度形态（scan-orch-app 最小装配）下 bean 不存在，自动跳过。

## 运维

- 一次性把旧目录显式纳入候选（可选，台账齐全时无需）：
  `UPLOAD_FILE_PATH_LEGACY_CANDIDATES=/path/to/AICodeaudit/backend/uploads`
- 迁移为 move 语义：旧目录中的台账制品会被移走；无台账文件的目录（如
  `uploads/repositories` git 缓存）不受影响，缓存未命中会自动重建。
- 双部署形态（单体 + 未来独立 scan-orch）同时运行时迁移幂等：后到者规范根已命中，
  直接记"已就位"。

## 相关代码

| 位置 | 职责 |
|---|---|
| `backend-common/.../artifact/ArtifactMigrationUtils.java` | move/copy 降级迁移、s3 写穿 |
| `backend-scan-orch/.../service/UploadPathHealingService.java` | 回源候选 + 并发去锁 + 迁入 |
| `backend-scan-orch/.../config/UploadRootStartupMigrator.java` | 台账驱动启动迁移 |
| `backend-scan-orch/.../controller/FileUploadController.java` | resolveUploadPath 接入 |
| 单测 | `UploadPathHealingServiceTest`（scan-orch）、`FileUploadControllerAstTest`（backend） |
