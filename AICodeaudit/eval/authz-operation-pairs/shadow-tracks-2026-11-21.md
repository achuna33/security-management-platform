# SHADOW 双轨占比采集记录（2026-11-21 窗口）

采集环境：authz-eval 隔离评测栈（candidate 构建，`audit.authorization-operation-units.enabled=true`），
模型 zhipuai/glm-5.3。日志源：容器 `/app/logs/audit.log`（info 级 JSON 日志，标记
`AUDIT_TRACK_DISPATCH_V1`；docker stdout 仅 WARN 级不可用，采集须读文件日志）。

## 窗口数据（2026-11-20T21:00Z 起，合成评测流量）

| 项目 | V2 attempts | V2 plans | V2 entries | SCOPE attempts | SCOPE plans |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1（python-H01 对） | 19 | 2 | 1 | 0 | 0 |
| 2（java-H01 探针） | 3 | 1 | 1 | 0 | 0 |

原始报告：`shadow-project1.json` / `shadow-project2.json`（shadow-tracks.py 输出，本目录未入库，
存于采集机 /tmp/authz-eval/）。

## 如实边界

- 窗口内流量全部来自 D6 盲测编排器（入口巡检 v2 轨），**SCOPE 轨为 0**：hit-defects 批量任务
  对该合成制品 `processed=0`（2 条 SAST findings 未进入 hit 筛选口径），无单元可派发。
- 因此本窗口占比（V2 100%）**不代表生产分布**——生产占比需在真实任务流量窗口重跑
  `shadow-tracks.py`（工具与打点已验证可用）。
- V2 `attemptsWithoutEntry=8`：authz/flow 等非入口单元派发不携带入口清单，符合打点语义
  （entryBasis 为冻结入口变体）。

## 采集命令（复用）

```bash
docker cp authz-eval-cand-backend:/app/logs/audit.log cand-audit.log
python3 - <<'PY'   # 从 JSON 日志还原 message 字段
import json
out=[]
for line in open('cand-audit.log',encoding='utf-8',errors='ignore'):
    if 'AUDIT_TRACK_DISPATCH_V1' in line:
        try: out.append(json.loads(line)['message'])
        except Exception: out.append(line.strip())
open('cand-dispatch.log','w').write('\n'.join(out)+'\n')
PY
python3 shadow-tracks.py --project <id> --start <ISO> --end <ISO> cand-dispatch.log
```
