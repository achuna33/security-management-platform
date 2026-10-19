# Flyway P2 灰度:存量库验证清单

> 适用:按《ddl-auto版本化迁移方案.md》§6 P2(评审 §8 决定)在下个发布窗口启用
> baseline-on-migrate。灰度期 ≥1 个发布周期且 ≥7 天,期间 ddl-auto 保持 update 双保险。

## 启用步骤(发布窗口执行)

1. `application.properties`:`spring.flyway.enabled=false` → `true`,取消
   `baseline-on-migrate` / `baseline-version=1` 两行注释。
2. 随发布部署(滚动/单机均可;多实例场景 Flyway 自带库级锁,配合 leader_lease 恢复锁)。

## 首个存量库启动后逐项核对

| # | 检查 | 期望 | 命令/位置 |
|---|------|------|-----------|
| 1 | baseline 登记 | 日志出现 `Successfully baselined schema` 且版本=1 | 启动日志 grep `baseline` |
| 2 | V2 执行 | 日志 `Successfully applied 003?/V2` 或 `Schema is up to date`(空 DDL 脚本) | 启动日志 grep `V2` |
| 3 | 基线表落库 | `flyway_schema_history` 表存在且含 baseline 与 V2 两行成功记录 | MySQL: `select * from flyway_schema_history;` |
| 4 | 无冲突错误 | 启动日志无 `Duplicate`/`already exists`/`FlywayException` | 启动日志 |
| 5 | 业务回归 | 登录、扫描触发、漏洞列表各跑一遍 | Web UI |
| 6 | ddl-auto 共存 | 启动日志 Hibernate 仍执行 update 且无新告警 | 启动日志 grep `update` |

## 新库(如有)首次启动核对

- `flyway_schema_history` 存在;表结构由 ddl-auto 从实体建;V1/V2 记录成功。

## 回滚步骤(任一核对失败时)

1. `spring.flyway.enabled` 改回 `false`,重启——基线表残留无害。
2. 业务不受影响(ddl-auto=update 一直独立工作)。
3. 失败现场保留 `flyway_schema_history` 导出 + 启动日志,登记到方案文档 §8 后再评估。

## 灰度通过标准(P3 前置)

- 全部核对项连续 ≥7 天、≥1 次完整发布节奏内零失败。
- 通过后才进入 P3 准备:空库 `clean+migrate` 一键建全 schema 冒烟(CI,MySQL service container)。
