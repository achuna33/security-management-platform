# Java 源码调用图算法切换说明

## 开关定义

- 表：`env_variables`
- 字段：`var_name = JavaSource_graph`
- 值语义：
  - `JavaParser`：使用现有 JavaParser 调用图算法（默认）
  - `AST`：使用新的 AST 指令式调用图算法
  - 其他值/空值/变量缺失：回退 `JavaParser`

## 生效入口

- 接口：`GET /api/neo4j/save-method-call-graph`
- 类：`Neo4jController#processJavaSourceStrategy`

流程：
1. 读取 `JavaSource_graph`
2. 选择 `JavaSourceCallGraphAlgorithm` 实现
3. 并发逐文件生成调用关系并落库 Neo4j

## AST 规则映射（与 getJarFileAST 对齐）


## 验证建议

1. 设定 `JavaSource_graph=JavaParser`，对同一项目执行调用图构建并记录节点/边数量。
2. 设定 `JavaSource_graph=AST`，重复执行并对比关键调用链。
3. 执行 SAST 自动审计，确认调用链查询和漏洞落库正常。


