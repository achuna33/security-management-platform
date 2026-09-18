# CodeQL 扫描引擎检测失败分析报告

> 分析日期：2026-04-07  
> 分析范围：`backend/.../audit/codeql/` 目录下全部 10 个文件  

---

## 一、失败原因总览

| 优先级 | 问题描述 | 文件 | 行号 | 影响 |
|--------|---------|------|------|------|
| **P0** | 临时目录从未清理，磁盘将快速耗尽 | `CodeQlEngine.java` | 169–176 | 系统级，必然导致最终失败 |
| **P0** | Docker 执行器无超时限制，任务可永久阻塞 | `CodeQlCliRunner.java` | 127 | 可用性，任务挂死 |
| **P1** | 无启用规则时直接抛异常，缺少降级 | `CodeQlEngine.java` | 194–198 | 常见场景下全扫描失败 |
| **P1** | `database upgrade` 对新建数据库可能报错，整链路中止 | `CodeQlCliRunner.java` / `LocalCodeQlRunner.java` | 64–67 / 43–50 | 每次全新扫描均可能触发 |
| **P2** | 泛型签名解析错误（按逗号分割会截断 `Map<K,V>`） | `CodeQlFindingMapper.java` | 352 | callGraph/方法ID生成偏差 |
| **P3** | 源文件路径硬编码 `src/main/java/`，非标准结构会定位失败 | `CodeQlFindingMapper.java` | 285 | 非 Maven 标准项目 finding 映射失败 |
| **P3** | `VulnerabilityDTO` 缺失 `engineType`/`ruleId` 字段 | `CodeQlFindingMapper.java` | 80–95 | 历史可追溯性差 |

---

## 二、各问题详细分析

### P0-1：临时目录从未清理

**位置：** `CodeQlEngine.java` 169–176

```java
finally {
    codeQlRunner.clearFallbackState();
    try {
        if (Files.exists(workDir)) {
            // Files.walk 在 Java 运行时删除即可，不在此处做递归细节
            // 交给系统清理或后续实现          ← !!!实际什么都没做!!!
        }
    } catch (Exception ignore) { }
}
```

**根本原因：** `finally` 块中有注释但无任何删除操作，每次扫描都会在系统 `tmp` 目录创建并遗留若干 GB 的工作目录（源码解压包 + CodeQL 数据库）。

**修复策略：** 在 `finally` 中用 `Files.walk` 逆序删除（先删子文件，再删目录）。

---

### P0-2：Docker 执行器无超时

**位置：** `CodeQlCliRunner.java` 127

```java
// Docker 版本：无超时，可永久阻塞
int exit = p.waitFor();

// Local 版本（正确）：有超时
boolean finished = p.waitFor(timeoutSeconds, TimeUnit.SECONDS);
```

**根本原因：** `CodeQlCliRunner.execDockerWithCodeql` 调用 `p.waitFor()` 不带超时参数，而同模块的 `LocalCodeQlRunner` 正确使用了带超时版本。两者行为不一致，在 Docker daemon 卡死或镜像拉取超时时，调用线程会永久阻塞。

**修复策略：** 复用 `AbstractCodeQlRunner` 中已有的 `codeqlRunnerTimeoutSeconds` 配置，添加与 Local 相同的超时逻辑。

---

### P1-1：无启用规则时直接抛异常

**位置：** `CodeQlEngine.java` 194–198

```java
if (enabledRules.isEmpty()) {
    ProgressManager.failProgress(pid, "CodeQL执行失败: 当前无启用的CodeQL规则语句");
    throw new IllegalStateException("No enabled CodeQL rule query found");
}
```

**根本原因：** 数据库中若无任何 `codeql_query` 不为空且 `enabled=true` 的规则，整个扫描直接宣告失败。这在初始部署、规则库未导入、规则全部禁用等普通情况下必然触发。

**修复策略：** 规则为空时降级为使用默认 query suite（`codeql.query.suites` 配置），继续执行 `runDatabaseAnalyze` 而非抛异常。记录 WARN 日志，提示用户导入规则。

---

### P1-2：database upgrade 对全新数据库可能失败

**位置：** `CodeQlCliRunner.java` 64–67，`LocalCodeQlRunner.java` 43–50

```java
public void runDatabaseUpgrade(Path srcDir, Path resultsDir) throws IOException {
    String upgradeArgs = "database upgrade " + dbDir;
    execDockerWithCodeql(upgradeArgs, srcDir, resultsDir);   // 失败则向上抛
}
```

**根本原因：** `codeql database upgrade` 设计用途是将旧版 CodeQL 数据库升级到当前版本。对于 `database create` **刚刚创建的全新数据库**，此命令通常无意义，在部分版本的 CodeQL CLI 中会以非零退出码结束（报 "already at the latest schema"），导致整条链路在 `upgrade` 阶段中止，后续 `analyze` 从未执行。

**修复策略：** 将 `database upgrade` 的失败从"致命"改为"可恢复警告"——捕获异常，记录 WARN，继续执行 `analyze`。

---

### P2：泛型类型签名解析错误

**位置：** `CodeQlFindingMapper.java` 352

```java
// 直接按逗号分割，遇到 Map<String, Integer> 会错误地生成3个参数
String[] params = paramsPart.split(",");
```

**根本原因：** Java 方法签名如 `void handleRequest(HttpServletRequest req, Map<String, Integer> data)` 在括号内有两个逗号，`split(",")` 会生成 3 段而非 2 段，导致参数类型全部错误，进而生成错误的 JNI 签名 / methodId，AI 侧无法匹配。

**修复策略：** 实现感知尖括号嵌套的分割逻辑，仅在 `depth==0` 时按逗号分割。

---

### P3-1：源文件路径硬编码

**位置：** `CodeQlFindingMapper.java` 285–290

```java
String marker = "src/main/java/";
int idx = uri.indexOf(marker);
if (idx >= 0) {
    return uri.substring(idx + marker.length());
}
```

**根本原因：** 仅识别 Maven 标准结构，对 Gradle multi-project、`src/test/java`、`src/main/kotlin` 等结构无效，findingMapper 会退化到 `Files.walk` 全量搜索（可能 OOM），乃至返回 `null` 触发 fallback 路径，callGraph 退化为 `UnknownClass.unknown()`。

**修复策略（已缓解）：** 在 `normalizeUriToRelativePath` 中补充更多常见结构的 marker，并限制 `Files.walk` 的深度上限。

---

## 三、修复清单

### 立即修复（P0 / P1）

- [x] **`CodeQlEngine.java`** — `finally` 块中添加真正的临时目录递归删除
- [x] **`CodeQlCliRunner.java`** — `execDockerWithCodeql` 添加超时与超时强杀
- [x] **`CodeQlEngine.java`** — 空规则时降级为默认 query suite，不再直接失败
- [x] **`CodeQlCliRunner.java` / `LocalCodeQlRunner.java`** — `runDatabaseUpgrade` 失败改为 WARN + 继续

### 短期修复（P2）

- [x] **`CodeQlFindingMapper.java`** — 泛型感知的参数列表分割

### 建议后续跟进（P3）

- [ ] `normalizeUriToRelativePath` 补充 `src/test/java`、`src/main/kotlin` 等 marker
- [ ] `Files.walk` 添加深度限制（`Files.walk(srcDir, 20)`）
- [ ] `VulnerabilityDTO` 补充 `engineType`/`ruleId` 字段（需 schema 变更）

---

## 四、执行链路与失败节点示意图

```
executeCodeQlScan(projectId)
  │
  ├─ loadEnabledCodeQlRules()    ❌P1-1: 空规则直接抛异常，后续全部跳过
  │
  ├─ extractUploadedArchive()    ✅
  │
  ├─ runDatabaseCreate()         ✅
  │
  ├─ runDatabaseUpgrade()        ❌P1-2: 全新库可能 exit≠0，整链路中止
  │                               (两个runner都无异常吞噬逻辑)
  ├─ runDatabaseAnalyzeWithRuleQueries()
  │    └─ [DockerRunner]         ❌P0-2: 无超时，线程永久阻塞
  │
  ├─ parseSarif()                ✅
  │
  ├─ mapFindings()
  │    └─ parseParameterTypes()  ❌P2: 泛型签名解析错误
  │
  └─ finally: cleanup workDir    ❌P0-1: 注释而非实际代码，磁盘泄漏
```
