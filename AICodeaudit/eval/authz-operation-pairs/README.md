# authz-operation-pairs — 水平越权操作授权配对评测材料（D0/D6）

按《Agent 水平越权审计能力提升详细开发方案》§15/§16 生成与维护。性质：**材料集**，不是已执行的评测成绩；真实模型盲测与独立裁决须另行授权后按 root-cause-contract-v2 执行。

## 生成

```bash
python3 ../generate-authz-operation-pairs.py --out dist/authz-operation-pairs
```

产出 12 组 × 2 变体（`H01`…`H12` / `vulnerable|fixed`），每组 `app.py` + `requirements.txt`。Python 栈：FastAPI + SQLAlchemy（首批锁定栈）。H10 为合法对照（两版均合法，测修复/合法样本误报）。

## D0 scripted 基线（已执行，2026-11-20）

`run-d0-baseline.py` 对 24 个变体做运行时行为验证，结果记录在
[d0-baseline-2026-11-20.md](./d0-baseline-2026-11-20.md)（探针 28/28 通过，原始数据
`d0-baseline-results.json`）。该层只证明夹具真值成立，不计真实模型召回。

## 场景与验证目标（§15.1）

| 编号 | 场景 | 必须验证 |
| --- | --- | --- |
| H01 | 同租户两用户访问私有对象 | tenant 相同不能替代 owner/成员授权 |
| H02 | 跨租户同对象 ID | 完整租户与对象绑定 |
| H03 | 校验 A，操作 B | 检查与实际目标不一致 |
| H04 | 父资源通过，子资源越界 | 父子归属关系 |
| H05 | 请求覆盖 user/tenant/owner | 请求来源与可信主体分离 |
| H06 | 返回 false、吞异常或部分分支绕过 | 检查实际阻断效果 |
| H07 | 重新赋值、别名和查询捕获 | 操作时的真实输入 |
| H08 | 批量首项/any 检查 | 每个实际操作项 |
| H09 | 列表、导出或关联序列化 | 最终返回域 |
| H10 | 合法共享（团队访问） | 合法访问不误报（两版 roots 均为空） |
| H11 | 全局过滤开启、关闭或旁路 | 当前操作的实际适用配置 |
| H12 | 读取授权后执行更新/删除 | 动作和字段权限一致 |

## Java 侧（第二批，锁定栈）

Java 组使用 Spring Boot 2.7.18、Spring MVC、Spring Security 主体和 Spring Data JPA，每个制品都有可编译的 Maven 工程。H01–H12 各配两个同操作实现。历史 MyBatis 样本见 JAVA-H-MAPPING.md。

## 离线打包与运行窗口

在本目录运行下列命令。打包器生成按内容寻址的源码 ZIP 与独立 truth.json。交付模型的材料为对应 ZIP 与适用政策。真值供独立裁决后的评分使用。

```sh
python3 package-pairs.py --out /tmp/authorization-corpus
python3 compare-builds.py --baseline baseline-1.json baseline-2.json baseline-3.json --candidate candidate-1.json candidate-2.json candidate-3.json
python3 shadow-tracks.py --project 7 --start 2026-11-20T00:00:00+08:00 --end 2026-11-21T00:00:00+08:00 application.log
```

比较工具接收六份 root-cause-score/2 评分报告。根因召回分母为 22 个目标根因，修复及合法样本分母为 26，24 个样本对均参与成对成功率。差值表分别给出逐次宏平均之差，以及多数结果比例差的保守区间。单项点估计和区间判定使用 §16.2 的预登记阈值。

运行窗口使用带时区的起止时刻，统计开始派发的计划与入口。计划按轨内计划 ID 去重。v2 统计冻结入口变体，scope 统计具备 ENTRYPOINT 来源的方法键，其他 scope 单元计入无法归属入口的派发次数。入口占比的分母为两轨各自去重后的数量之和。生产窗口应使用覆盖全部实例的该时段日志。

## 双构建评测与聚合（方案 §16.1/§16.4）

- 基线构建使用本轮工作区对应、尚无逐操作授权单元的 Git 提交 `b819d1daaeca365c49236dc7ea436a49e2144a9f`。改造构建应记录包含本次实现的制品摘要。同一夹具、同一真值、同一聚合规则，各 3 次独立运行。
- 主指标：逐次运行宏平均；次指标：多数表决（无多数记 `INCONSISTENT` 单列）；`UNRESOLVED/FAILED/NOT_EXECUTED` 留在召回分母；Wilson 95% 区间必报；点估计达标但下界不足只能称"样本集达标"。
- 打包与判定沿用 `root-cause-contract-v2.md` 与 `package-root-cause-corpus.py` / `import-root-cause-run.py`；真值（roots/anchors）在打包阶段填写，与被审源码、RAG、提示词隔离。

## 已知边界

- 夹具为最小可解析工程，用于操作清单展开、授权关系与服务端守门的合同与语义回归；scripted 层不冒充真实模型召回（§15.3）。
- 未含政策包的运行中，H10 等政策依赖场景按设计保持 UNRESOLVED；需要政策输入的评测用 `authorization-policy-pack/1`（environment=TEST）在评测模式注入。
