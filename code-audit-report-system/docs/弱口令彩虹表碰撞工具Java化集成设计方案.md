# 弱口令彩虹表碰撞工具 Java 化集成设计方案

## 1. 背景与目标

现有 `密码爆破工具` 是 Go 编写的离线弱口令碰撞工具，支持文本哈希碰撞与 Excel 账号密码表碰撞。目标是在漏洞管理平台中以 Java/Spring Boot 方式重构该工具能力，并提供平台化页面、权限控制和操作审计能力。

本功能定位为“已授权的离线弱口令审计”，不做在线登录爆破，不对外部系统发起认证请求，不内置网络探测能力。

当前页面使用方式调整为“即时检测工具”，不再要求创建项目或创建审计任务：

- 单条检测：用户在页面输入一个明文密码、哈希或密文，系统立即返回是否命中弱口令字典。
- Excel 批量检测：用户上传 `.xlsx`，系统按行检测并在页面展示结果。
- 检测形式：明文检测、密文检测。
- 弱口令字典：默认内置 Go 项目 `dist/dicts/weakpasswords_cn.txt` 中文弱口令字典，同时保留 `weakpasswords_complex.txt` 与 `weakpasswords_merged.txt` 作为资源。

## 2. 现有工具能力梳理

### 2.1 输入模式

1. 文本模式
   - 候选明文字典：每行一个候选密码。
   - 目标哈希/密文文件：每行一个十六进制哈希或密文。
   - 输出：命中项 `hash -> plaintext`。

2. Excel 账号密码表模式
   - 第一张 Sheet。
   - 必填列：`账号`、`密码`。
   - 可选列：`盐`、`salt`、`盐拼接方式`、`salt-mode`。
   - 行级盐优先于全局盐；行级盐拼接方式为空时使用全局配置。
   - 输出 Excel 仅包含碰撞成功行，保留原始列并追加 `碰撞明文`。

### 2.2 算法能力

摘要算法：

- `md5`
- `sha1`
- `sha256`
- `sha512`
- `sm3`

对称加密算法：

- `aes-ecb`
- `aes-cbc`
- `des-ecb`
- `des-cbc`
- `3des-ecb`
- `3des-cbc`
- `sm4-ecb`
- `sm4-cbc`

非对称密文检测算法：

- `rsa`：RSA 加密密码检测。用户提交授权的 RSA 私钥 PEM 与待检测的 Base64/hex 密文，服务端先解密密文，再将明文（或按盐规则还原后的密码）与弱口令字典比对：
  - 密码库装载阶段可使用对应 RSA 公钥调用统一算法转换，将弱口令条目加密为 Base64 密文；检测阶段使用私钥解密这些目标密文后再比对字典；
  - 支持 PKCS#8（`BEGIN PRIVATE KEY`）和 PKCS#1（`BEGIN RSA PRIVATE KEY`）私钥 PEM；
  - 使用 `RSA/ECB/PKCS1Padding` 兼容常见 RSA 加密密码实现；
  - 统一算法转换支持使用 RSA 公钥按需生成装库密文；但 RSA 标准填充具有随机性，不能像哈希或固定 IV 对称算法一样把重复加密结果作为稳定索引，检测侧直接使用私钥解密目标后比对；
  - 私钥不写入检测结果或操作日志；异步任务按现有任务密钥配置保存并仅用于授权任务处理，生产环境应结合 KMS/HSM 或应用侧密钥加密存储。

通用规则：

- 盐拼接方式：`prepend` 表示 `salt + password`，`append` 表示 `password + salt`。
- 对称加密使用 PKCS#7 padding，结果以小写 hex 匹配。
- CBC 模式必须提供 IV。
- 对称算法必须提供 hex key。
- Excel 模式按“盐值 + 盐拼接方式”分组碰撞，字典只读取一次。

## 3. 平台集成边界

建议新增独立菜单“弱口令检测”，归属于“安全人员工作区”。页面不绑定项目、系统或安全审计任务。

推荐业务流：

```mermaid
flowchart LR
  A["输入明文/密文"] --> B["单条检测"]
  C["上传 Excel"] --> D["批量检测"]
  B --> E["页面展示命中结果"]
  D --> E
```

## 4. 后端技术方案

### 4.1 包结构

新增包建议：

```text
com.audit.passwordaudit
├── controller
│   └── PasswordAuditController.java
├── dto
│   ├── PasswordAuditTaskCreateRequest.java
│   ├── PasswordAuditTaskDto.java
│   ├── PasswordAuditResultDto.java
│   └── PasswordAuditStatsDto.java
├── model
│   ├── PasswordAuditTask.java
│   ├── PasswordAuditResult.java
│   └── PasswordDictionary.java
├── repository
│   ├── PasswordAuditTaskRepository.java
│   ├── PasswordAuditResultRepository.java
│   └── PasswordDictionaryRepository.java
├── service
│   ├── PasswordAuditService.java
│   ├── PasswordCrackEngine.java
│   ├── PasswordTransformService.java
│   ├── PasswordExcelParser.java
│   ├── PasswordResultExportService.java
│   └── PasswordAuditVulnerabilityService.java
└── crypto
    ├── SaltMode.java
    ├── PasswordAlgorithm.java
    └── EcbBlockCipher.java
```

### 4.2 Java 重构映射

| Go 模块 | Java 模块 | 说明 |
|---|---|---|
| `hashutil/hash.go` | `PasswordTransformService` | MD5/SHA/SM3 摘要、盐拼接 |
| `cipherutil/cipher.go` | `PasswordTransformService` + `EcbBlockCipher` | AES/DES/3DES/SM4、ECB/CBC、PKCS#7 |
| `algo/algo.go` | `PasswordAlgorithm` | 算法枚举、参数校验、统一 compute |
| `cracker/cracker.go` | `PasswordCrackEngine#runTextMode` | 文本目标碰撞 |
| `cracker/xlsx.go` | `PasswordExcelParser` + `PasswordCrackEngine#runExcelMode` | Excel 解析、行级盐、结果排序 |

### 4.3 加密算法实现

JDK 可直接支持：

- MD5、SHA-1、SHA-256、SHA-512：`MessageDigest`
- AES、DES、3DES CBC：`Cipher`，转换名分别为 `AES/CBC/PKCS5Padding`、`DES/CBC/PKCS5Padding`、`DESede/CBC/PKCS5Padding`
- AES/DES/3DES ECB：`Cipher`，转换名使用 `*/ECB/PKCS5Padding`

SM3/SM4 建议引入 Bouncy Castle：

```xml
<dependency>
  <groupId>org.bouncycastle</groupId>
  <artifactId>bcprov-jdk15on</artifactId>
  <version>1.70</version>
</dependency>
```

说明：

- 平台当前 `pom.xml` 编译目标是 Java 8，选用兼容 Java 8 的 Bouncy Castle 版本。
- Java `PKCS5Padding` 在块加密实现中等价覆盖 8/16 字节块的 PKCS#7 使用场景，可保持与 Go 工具输出一致。
- 若离线环境无法新增三方依赖，第一阶段可先交付 MD5/SHA/AES/DES/3DES，SM3/SM4 作为第二阶段补齐。

### 4.4 任务执行模型

使用数据库任务 + 线程池异步执行：

- 创建任务后状态为 `pending`。
- 后端提交到 `ThreadPoolTaskExecutor`，状态改为 `running`。
- 任务执行中定期更新 `processed_count`、`hit_count`、`progress_percent`。
- 完成后状态为 `completed`；异常为 `failed`；用户取消为 `cancelled`。
- 服务重启后将 `running` 且长时间未更新的任务标记为 `failed` 或 `interrupted`。

执行建议：

- 默认并发数为 `min(可用 CPU, 8)`。
- 每个任务可配置并发数，但需要设置平台上限。
- 字典文件采用流式读取，避免一次性加载超大字典。
- 目标哈希集合可加载为 `HashMap<String, List<TargetRow>>`，便于 O(1) 匹配。
- Excel 行级盐较多时按 `salt + saltMode` 分组，避免重复解析输入。

### 4.5 数据库设计

新增 Flyway 脚本建议：`V55__password_audit.sql`。

```sql
CREATE TABLE password_audit_tasks (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  task_name VARCHAR(255) NOT NULL,
  mode VARCHAR(32) NOT NULL,
  algorithm VARCHAR(32) NOT NULL,
  salt VARCHAR(512) NULL,
  salt_mode VARCHAR(32) NOT NULL DEFAULT 'prepend',
  key_hex VARCHAR(512) NULL,
  iv_hex VARCHAR(512) NULL,
  dictionary_id BIGINT NULL,
  dictionary_name VARCHAR(255) NULL,
  target_file_path VARCHAR(1024) NULL,
  target_file_name VARCHAR(255) NULL,
  output_file_path VARCHAR(1024) NULL,
  project_id BIGINT NULL,
  project_name VARCHAR(255) NULL,
  system_id BIGINT NULL,
  system_name VARCHAR(255) NULL,
  security_audit_task_id BIGINT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'pending',
  total_count BIGINT NOT NULL DEFAULT 0,
  processed_count BIGINT NOT NULL DEFAULT 0,
  hit_count BIGINT NOT NULL DEFAULT 0,
  progress_percent DECIMAL(5,2) NOT NULL DEFAULT 0,
  error_message TEXT NULL,
  created_by_id BIGINT NULL,
  created_by_name VARCHAR(128) NULL,
  started_at DATETIME NULL,
  completed_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_password_audit_task_status (status),
  INDEX idx_password_audit_task_system (system_id),
  INDEX idx_password_audit_task_project (project_id),
  INDEX idx_password_audit_task_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE password_audit_results (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  task_id BIGINT NOT NULL,
  row_no INT NULL,
  account VARCHAR(255) NULL,
  target_value VARCHAR(1024) NOT NULL,
  salt VARCHAR(512) NULL,
  salt_mode VARCHAR(32) NULL,
  plaintext_cipher TEXT NULL,
  plaintext_masked VARCHAR(255) NULL,
  original_row_json JSON NULL,
  vulnerability_id BIGINT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_password_audit_result_task (task_id),
  INDEX idx_password_audit_result_account (account),
  CONSTRAINT fk_password_audit_result_task
    FOREIGN KEY (task_id) REFERENCES password_audit_tasks(id)
    ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE password_dictionaries (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  name VARCHAR(255) NOT NULL,
  source_type VARCHAR(32) NOT NULL DEFAULT 'builtin',
  file_path VARCHAR(1024) NOT NULL,
  password_count BIGINT NOT NULL DEFAULT 0,
  enabled TINYINT(1) NOT NULL DEFAULT 1,
  created_by_id BIGINT NULL,
  created_by_name VARCHAR(128) NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_password_dictionary_enabled (enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

结果明文安全建议：

- 页面默认只展示 `plaintext_masked`，例如 `12****`。
- `plaintext_cipher` 使用平台服务端密钥加密存储，只有具备结果导出权限时后端解密写入导出文件。
- 若安全合规要求更高，可不落库明文，只生成一次性导出文件，并设置到期自动清理。

### 4.6 API 设计

基础路径：`/api/password-audits`。

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/password-audits` | 任务列表，支持状态、系统、项目、创建人、时间过滤 |
| `POST` | `/api/password-audits` | 创建并启动审计任务，multipart 上传目标文件 |
| `GET` | `/api/password-audits/{id}` | 任务详情与统计 |
| `GET` | `/api/password-audits/{id}/results` | 命中结果分页 |
| `POST` | `/api/password-audits/{id}/cancel` | 取消任务 |
| `GET` | `/api/password-audits/{id}/export` | 导出命中结果 Excel |
| `GET` | `/api/password-audits/template` | 下载账号密码 Excel 模板 |
| `GET` | `/api/password-dictionaries` | 字典列表 |
| `POST` | `/api/password-dictionaries` | 上传自定义字典 |
| `DELETE` | `/api/password-dictionaries/{id}` | 删除自定义字典 |

创建任务请求字段：

```text
taskName
mode: text | xlsx
algorithm
salt
saltMode
keyHex
ivHex
dictionaryId 或 dictionaryFile
targetFile
projectId
systemId
securityAuditTaskId
workers
authorizationNote
```

### 4.7 权限与审计

新增菜单权限：

- `password-audits`：弱口令审计菜单

新增操作权限：

- `password-audits-create`：创建审计任务
- `password-audits-cancel`：取消任务
- `password-audits-export`：导出结果
- `password-dictionaries-manage`：管理字典

默认角色建议：

- 超级管理员：全部权限。
- 安全审计人员、安全测试人员：任务创建、查看、导出。
- 需求人员：仅查看与自己需求/系统相关的任务摘要，不显示结果明文。
- 开发人员：默认不开放弱口令审计菜单。

审计日志记录：

- 创建任务
- 上传目标文件/字典
- 查看结果详情
- 导出结果
- 取消任务
- 删除任务或字典

## 5. 前端页面设计

### 5.1 菜单位置

在“安全人员工作区”新增：

```text
弱口令审计 /password-audits
```

图标建议：`Key`、`VpnKey` 或 Ant Design `KeyOutlined`。

### 5.2 页面布局

页面采用工作台式布局，不做营销式首页。

顶部区域：

- 标题：弱口令审计
- 主要操作：新建审计、字典管理、下载模板
- 统计条：任务总数、运行中、命中账号数、已完成数

列表筛选：

- 任务名称
- 状态
- 算法
- 应用系统
- 审计项目
- 创建人
- 创建时间

任务表格列：

- 任务名称
- 关联项目/系统
- 算法
- 输入模式
- 状态
- 进度
- 目标数
- 命中数
- 创建人
- 创建时间
- 操作

行操作：

- 查看
- 导出
- 取消

### 5.3 新建审计弹窗/抽屉

建议使用 `Drawer`，分为四段：

1. 基础信息
   - 任务名称
   - 关联项目
   - 关联应用系统
   - 关联安全审计任务
   - 授权说明

2. 输入文件
   - 输入模式：文本哈希 / Excel 账号密码表
   - 上传目标文件
   - 下载 Excel 模板
   - 选择内置字典或上传临时字典

3. 算法参数
   - 算法选择
   - 盐值
   - 盐拼接方式：盐 + 密码 / 密码 + 盐
   - Key hex
   - IV hex
   - 并发数

4. 风险确认
   - 勾选“已获得系统负责人授权”
   - 提示结果包含敏感信息，仅限安全审计使用

表单联动：

- 选择摘要算法时隐藏 Key/IV。
- 选择 ECB 时显示 Key、隐藏 IV。
- 选择 CBC 时同时显示 Key/IV。
- 选择 Excel 模式时展示模板说明。
- 上传 `.xlsx` 以外文件时按文本模式校验。

### 5.4 任务详情页或详情抽屉

建议路由：`/password-audits/:id`。

信息分区：

- 基本信息：任务名、状态、创建人、系统、项目、开始/完成时间。
- 参数信息：算法、盐拼接方式、是否使用行级盐、字典名称、并发数。
- 执行统计：目标数、候选数、已处理数、命中数、命中率。
- 命中结果：分页表格。

命中结果列：

- 账号
- 目标哈希/密文，默认中间脱敏，可复制需权限
- 盐
- 盐拼接方式
- 碰撞明文，默认脱敏
- 操作：导出结果

### 5.5 字典管理

放在弱口令审计页右上角弹窗或独立页。

字段：

- 字典名称
- 来源：内置 / 上传
- 密码条数
- 更新时间
- 启用状态
- 操作：下载、删除、设为默认

内置字典建议从原工具迁移：

- `weakpasswords_cn.txt`
- `weakpasswords_merged.txt`
- `weakpasswords_complex.txt`

## 6. 文件存储与清理

建议目录：

```text
uploads/password-audits/{taskId}/target.xlsx
uploads/password-audits/{taskId}/result.xlsx
uploads/password-dictionaries/{dictionaryId}/wordlist.txt
```

清理策略：

- 目标文件保留 30/90/180 天可配置。
- 导出文件可重新生成，不必长期保留。
- 删除任务时级联删除结果记录与任务目录。
- 上传文件限制大小、扩展名和 MIME，禁止路径穿越。

## 7. 开发阶段计划

### 阶段一：核心能力 Java 化

- 新增算法枚举、盐拼接、摘要计算。
- 实现 AES/DES/3DES ECB/CBC。
- 实现文本模式碰撞。
- 实现 Excel 账号密码表解析与输出。
- 增加与 Go 测试数据等价的单元测试。

验收：

- `testdata/hashes.txt` 等样例与 Go 工具结果一致。
- Excel 命中行、顺序、追加列与 Go 工具一致。

### 阶段二：平台任务化

- 新增数据库表、实体、Repository。
- 新增异步任务执行服务。
- 新增任务创建、列表、详情、取消、导出 API。
- 接入操作日志。
- 接入权限目录和默认角色权限。

验收：

- 可上传 Excel 创建任务。
- 任务可展示进度和结果。
- 异常任务有明确错误信息。
- 非授权用户无法导出结果。

### 阶段三：页面开发

- 新增菜单和路由。
- 开发任务列表页。
- 开发新建审计 Drawer。
- 开发任务详情页/抽屉。
- 开发字典管理弹窗。
- 增加结果导出和任务取消交互。

验收：

- 页面在 1366px 桌面与移动宽度下不重叠。
- 算法参数联动正确。
- 任务运行中进度自动刷新。

### 阶段四：安全加固与运维

- 明文结果加密存储或短期留存。
- 任务并发、字典大小、文件大小配置化。
- 服务重启后的任务恢复/中断处理。
- 敏感导出操作二次确认。
- 增加清理定时任务。

验收：

- 超大字典不会导致内存溢出。
- 并发任务数量受控。
- 敏感操作可在操作日志追踪。

## 8. 测试方案

单元测试：

- 摘要算法：无盐、prepend、append。
- 对称算法：ECB/CBC、Key/IV 校验。
- Excel 表头识别：中文、英文、别名。
- 行级盐优先级。
- 输出 Excel 只保留命中行。

集成测试：

- 创建任务并执行完成。
- 任务取消。
- 导出结果。
- 权限拦截。

兼容测试：

- 使用原工具 `testdata` 目录中的样例文件做 Java/Go 结果比对。
- 使用 `templates/account_password_template.xlsx` 验证平台模板。

性能测试：

- 10 万候选字典。
- 100 万候选字典。
- 1 万目标哈希。
- 多行级盐 Excel。

## 9. 风险与决策点

1. SM3/SM4 依赖
   - 推荐使用 Bouncy Castle。
   - 若离线交付不能新增依赖，先降级交付摘要和常规对称算法。

2. 明文结果保存
   - 推荐加密落库并页面脱敏。
   - 高安全要求场景下可只生成短期导出文件，不落库明文。

3. 大字典性能
   - 第一版使用单机线程池。
   - 后续如有千万级字典需求，再考虑任务分片和预计算索引。

4. 功能命名
   - 页面建议命名为“弱口令审计”。
   - 避免使用“爆破”作为平台菜单名，减少误解并贴合授权审计场景。

## 10. 推荐优先级

MVP 必做：

- MD5/SHA/AES/DES/3DES Java 化。
- Excel 模式。
- 任务列表、创建、详情、导出。
- 权限与操作日志。

第二批：

- SM3/SM4。
- 字典管理。
- 明文加密落库与结果清理。

第三批：

- 任务恢复。
- 性能面板。
- 多字典组合。
- 弱口令治理统计大盘。
