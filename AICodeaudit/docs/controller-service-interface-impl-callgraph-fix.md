# Controller → Service 接口实现类调用图断链：问题与修复

> 状态：已修复  
> 更新日期：2026-08-27  
> 关联任务：`SAST-BREAK-P1-02`（见 [sast-chain-break-remediation-todo.md](./sast-chain-break-remediation-todo.md)）

## 1. 问题现象

在 Neo4j 关系图中，Spring 项目常见的调用链应为：

```text
UserController.run → IUserService.save → UserServiceImpl.save → ... → sink
```

实际扫描结果往往停留在接口层：

```text
UserController.run → IUserService.save   （断链，无实现类）
```

具体表现：

| 边 | 是否生成 |
|---|---|
| `Controller.method → Interface.method` | 通常有 |
| `Controller.method → ServiceImpl.method` | 经常缺失 |
| `Interface.method → ServiceImpl.method` | 经常缺失 |

Neo4j 从 Controller 向下遍历时，在接口方法节点处无法继续到达 `*ServiceImpl`、`*Mapper` 等实现类，导致 SAST 调用链、污点追踪和关系图查询在接口层断链。

## 2. 背景：调用图如何构建

内置 SAST 调用图采用两阶段流水线：

```text
制品解包
  → Phase 1：预扫描全部 .java / .class，构建 globalDeclarationIndex
  → Phase 2：逐文件解析方法调用，写入 Method 节点与 CALLS 边
  → 写入 Neo4j
```

Phase 1 在 `MethodCallGraphService.preScanAllDeclarations()` 中完成，登记：

- 类型与方法声明
- `implements` / `extends` 继承关系（`\u0001impl:` / `\u0001parent:` 索引）
- Spring 组件注解（`@Service` / `@Component` / `@Repository` / `@Mapper`）

Phase 2 由 `AstInstructionMethodCallGraphGenerator`（默认 `JavaSource_graph=AST`）解析每个方法体内的 `MethodCallExpr`，生成 `CALLS` 边。

**重要**：系统没有单独的「Controller 检测器」或「Service 检测器」。Controller → Service 就是普通的方法调用边，依赖字段声明类型的静态解析 + 接口到实现类的补边逻辑。

## 3. 根因分析

### 3.1 设计层面：静态类型 vs 运行时多态

典型 Spring 代码：

```java
@RestController
class UserController {
    @Autowired
    private IUserService userService;

    public void run(String cmd) {
        userService.save(cmd);  // 静态类型是接口 IUserService
    }
}
```

解析时：

1. `resolveOwner()` 根据字段声明类型得到 `IUserService`（**不是** `UserServiceImpl`）
2. 必然生成 `Controller.run → IUserService.save`
3. 是否生成到 `UserServiceImpl.save` 的边，取决于 `findImplementationMethodTargets()` 是否成功

当前策略是「声明类型必连 + 类型层级补边」，而不是 Spring 运行时 Bean 装配解析。这是静态分析的固有限制，见 [java-high-precision-static-analysis-architecture.md](./java-high-precision-static-analysis-architecture.md) 第 3.2 节。

### 3.2 补边失败的具体原因

#### （1）实现类不在扫描范围内（最常见）

补边依赖 Phase 1 全局索引中存在 `UserServiceImpl`，且已登记 `implements IUserService`。

以下情况会导致 `\u0001impl:IUserService` 为空：

- 多模块项目只上传了 controller 模块，impl 模块未包含在制品内
- `scanComponentVulnerabilities=false` 时，依赖目录（如 `BOOT-INF/lib/`）可能被黑名单跳过
- 实现类仅存在于外部 JAR，未解包或未纳入扫描
- 实现类源码/字节码预扫描失败，类型关系未登记

#### （2）类型 FQN 解析错误

`resolveOwner()` 依赖 `fieldTypeMap` + `importMap`。解析失败时会回退到 `currentClass`（Controller 自身），导致从错误的 owner 查找实现类。

常见触发场景：

- 通配符 import 未正确解析（`import com.demo.service.*`）
- 同包类未 import 但字段类型解析失败
- Lombok 生成字段（`@RequiredArgsConstructor` 等）未被 AST 识别

#### （3）实现类候选超过上限后整批放弃（修复前）

修复前 `MAX_IMPLEMENTATION_EDGE_TARGETS = 5`。当接口有超过 5 个具体实现时，`findConcreteImplementations()` 返回 `null`，**一条实现边都不补**。

这是保守策略（避免一对多全连导致误报爆炸），但副作用是「宁可全断也不部分连」。

#### （4）方法签名匹配失败

`selectDeclaredMethod()` 在多个候选方法时，修复前直接返回 `null`，放弃补边。

触发场景：

- 同名同参数个数的重载，`callDescriptor` 无法消歧
- 泛型/桥接方法导致接口与实现的方法描述符不一致
- 实现类方法定义在泛型父类中，层级遍历未命中

#### （5）Spring 运行时语义未建模

| Spring 特性 | 当前处理方式 |
|---|---|
| `@Autowired` 注入 | 只读字段**声明类型**，不解析 Bean 定义 |
| `@Qualifier` / `@Primary` | 未建模 |
| JDK 动态代理 / CGLIB | 代理类通常不在源码中 |
| `@Service` 等注解 | 写入 `\u0001spring:` 索引，修复前**未参与** impl 查找优先级 |

#### （6）单文件解析阶段的时序与漏补

即使全局索引最终完整，单文件解析时 `addImplementationTargets()` 仍可能因上述原因漏补。修复前**没有**项目级后处理，漏补边会直接进入 Neo4j。

### 3.3 问题成因总结

```text
Controller 调用 userService.method
  → 解析 owner = 接口 FQN
  → 生成 Controller → Interface.method（必有）
  → findImplementationMethodTargets()
       ├─ impl 类不在索引？        → 停在接口
       ├─ 实现类 > 5 个（修复前）？ → 停在接口
       ├─ 方法签名歧义？            → 停在接口
       └─ 成功                      → 补到 ServiceImpl.method
```

**本质**：接口边来自 AST 调用解析；实现类边来自类型层级索引 + 方法签名匹配。任一环节失败，图就停在接口。

## 4. 已实现的解决方案

### 4.1 项目级后处理补边（核心）

新增 `InterfaceImplementationBridgeAugmenter`，在**全部文件解析完成、写入 Neo4j 之前**统一补桥。

**接入点**：`CallGraphParseService.persistAccumulator()`，覆盖全量扫描、混编、流式、增量等所有写库路径。

**补边规则**：对图中每条 `caller → callee` 边，若 `callee` 属于接口/抽象类方法，则：

1. 基于 `globalDeclarationIndex` 查找具体实现类方法
2. 补 `caller → impl.method`
3. 补 `interface.method → impl.method`（避免 Neo4j 遍历在接口节点断链）

补上的边标记为：

- `sources = ["SYNTHETIC"]`
- `syntheticReason = "interface-implementation-bridge"`

**涉及文件**：

- `backend/src/main/java/com/codeaudit/code_audit_backend/utils/callgraph/InterfaceImplementationBridgeAugmenter.java`（新增）
- `backend/src/main/java/com/codeaudit/code_audit_backend/scan/CallGraphParseService.java`（写库前调用）

### 4.2 多实现类：截断代替整批放弃

**修复前**：实现类候选 > 上限 → 返回空列表，不补任何边。

**修复后**：

- 上限从 **5 提升至 12**（`MethodCallGraphGenerator.maxImplementationEdgeTargets()`）
- 超出上限时**截断保留前 N 个**，不再整批丢弃
- 排序规则：**Spring Bean（`@Service` 等）优先**，其次按类名字典序

**涉及文件**：

- `backend/src/main/java/com/codeaudit/code_audit_backend/utils/MethodCallGraphGenerator.java`
  - `findConcreteImplementations()`
  - `sortConcreteImplementations()`

### 4.3 重载歧义时仍能补边

**修复前**：`selectDeclaredMethod()` 在多个候选时返回 `null`。

**修复后**：多个候选时按 Spring Bean 优先、方法 ID 字典序选取第一个，避免因此完全漏补。

**涉及文件**：

- `backend/src/main/java/com/codeaudit/code_audit_backend/utils/MethodCallGraphGenerator.java`
  - `selectDeclaredMethod()`
  - `classNameFromMethodId()`（新增辅助方法）

### 4.4 单文件解析阶段逻辑保持不变

`AstInstructionMethodCallGraphGenerator.addImplementationTargets()` 仍在 Phase 2 单文件解析时尝试补边；项目级后处理作为**兜底**，修复 Phase 2 漏补的情况。

**涉及文件**：

- `backend/src/main/java/com/codeaudit/code_audit_backend/utils/callgraph/AstInstructionMethodCallGraphGenerator.java`
  - 统一使用 `MethodCallGraphGenerator.maxImplementationEdgeTargets()` 作为上限

## 5. 期望的图结构（修复后）

以 `BillingController → BillingService → BillingServiceImpl` 为例，修复后期望存在：

```text
BillingController.run
  → BillingService.charge          （接口边，保留）
  → BillingServiceImpl.charge      （实现类边，caller 直连）

BillingService.charge
  → BillingServiceImpl.charge      （桥接边，避免遍历停在接口）
```

对应单元测试：

- `AstInterfaceImplementationCallGraphTest`
- `InterfaceImplementationBridgeAugmenterTest`
- `BytecodeInterfaceImplementationCallGraphTest`

## 6. 验证方法

### 6.1 重新扫描

对目标项目执行**全量扫描**（建议先全量，确保所有模块的 impl 类进入 Phase 1 索引）。

### 6.2 Neo4j 查询

```cypher
MATCH (c:Method)-[:CALLS]->(i:Method)-[:CALLS]->(impl:Method)
WHERE c.className CONTAINS 'Controller'
  AND i.className CONTAINS 'Service'
  AND NOT i.className CONTAINS 'Impl'
  AND impl.className CONTAINS 'Impl'
RETURN c.logicalId, i.logicalId, impl.logicalId
LIMIT 20
```

检查合成补边：

```cypher
MATCH ()-[r:CALLS]->()
WHERE r.syntheticReason = 'interface-implementation-bridge'
RETURN count(r) AS bridgeEdgeCount
```

### 6.3 日志

全量/增量写库前若发生补边，日志输出：

```text
[CallGraph] 接口实现补边完成 projectId=... newMethods=... newEdges=...
```

## 7. 仍可能断链的情况

以下场景修复后仍可能无法连到实现类，属于静态分析能力边界或数据范围问题：

| 场景 | 说明 |
|---|---|
| 实现类不在扫描制品内 | 索引中无 impl 类，补边无从谈起 |
| 接口实现类 > 12 个 | 只连前 12 个（Spring Bean 优先） |
| `@Qualifier` / 动态代理 | 运行时装配，静态分析未建模 |
| 复杂反射 / 工厂动态分派 | 需反射补边或其他增强，不在本次范围 |
| `JavaSource_graph=JavaParser` | 旧算法，重载/链式调用更容易断链；默认应为 `AST` |

## 8. 相关代码索引

| 模块 | 路径 |
|---|---|
| 项目级补边 | `utils/callgraph/InterfaceImplementationBridgeAugmenter.java` |
| 实现类查找 | `utils/MethodCallGraphGenerator.findImplementationMethodTargets()` |
| AST 单文件补边 | `utils/callgraph/AstInstructionMethodCallGraphGenerator.addImplementationTargets()` |
| 写库前接入 | `scan/CallGraphParseService.persistAccumulator()` |
| Phase 1 预扫描 | `neo4j/service/MethodCallGraphService.preScanAllDeclarations()` |
| Neo4j 边写入 | `neo4j/repository/MethodRepository`（`MERGE (a)-[:CALLS]->(b)`） |
| 单元测试 | `utils/callgraph/AstInterfaceImplementationCallGraphTest.java` |
| 补边测试 | `utils/callgraph/InterfaceImplementationBridgeAugmenterTest.java` |

## 9. 与既有文档的关系

- [sast-chain-break-remediation-todo.md](./sast-chain-break-remediation-todo.md)：`SAST-BREAK-P1-02` 原始任务与验收标准
- [java-high-precision-static-analysis-architecture.md](./java-high-precision-static-analysis-architecture.md)：多态分派与静态分析边界
- [neo4j-调用图断链治理计划.md](./neo4j-调用图断链治理计划.md)：Neo4j 写库、查询、增量等断链治理（与本次接口补边互补）
