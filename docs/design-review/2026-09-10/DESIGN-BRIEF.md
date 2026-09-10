# AI 代码审计系统 — 视觉与体验改造交付说明

日期：2026-09-10 · 分支：`feature/microservice-m0` · 范围：`AICodeaudit/frontend`

## 设计简报（已确认方向）

- **气质**：审计工作台即精密仪器——示波器式的冷静面板、等宽数字、克制的信号色，数据是唯一装饰。
- **色板**：品牌钢青 `#15507E`（hover `#1B6398`）；页面冷灰白 `#F4F6F8`；表面 `#FFFFFF`；正文石墨 `#1D2530`；信号色降饱和（错误 `#C2413B` / 警告 `#B57509` / 成功 `#2E7D4F`）。深色皮肤为石墨蓝黑 `#14181F` + 钢青高亮 `#4A87B8`。
- **字体角色**：UI 正文 PingFang SC/Inter；**数据等宽**（漏洞编号、路径、行号、统计数字，`--font-mono` + tabular-nums）；代码高亮 oneLight/vscDarkPlus 不变。
- **布局原则**：品牌只在侧栏出现一次；紧凑页头（17px 标题）；表格 middle 密度 + 表头降噪；关键路径 ≤2 击。
- **签名元素（唯一）**：**示波器网格**——图表/空态/登录品牌板的坐标纸底纹（`.scope-grid` / `--grid-line`）。全站无渐变、无粒子、无发光；`prefers-reduced-motion` 全局禁用动画。

## 落地内容（4 批次）

| 批次 | 内容 | 关键文件 |
|---|---|---|
| 1 主题骨架 | 三套皮肤 token 重塑；antd 适配（34px 控件、6/8/10 圆角、菜单选中 2px 竖线）；CSS 变量补齐（风险色/网格线/滚动条）；global.css 重写（扁平侧栏顶栏、去渐变按钮、表格降噪）；Layout 去双 logo、去假通知角标、内容 padding 对称 | `themes/skins/*`、`themes/{global.css,pageStyles.ts,applyCssVariables.ts,adapters/antdTheme.ts}`、`components/{Layout,TechBackground}.tsx` |
| 2 数据可信 | 仪表盘接 `GET /api/dashboard/stats` 真实数据；recharts 严重度分布条形图；任务完成度仪表环；高危卡直达 `/vulnerabilities?severity=high` | `pages/Dashboard.tsx` |
| 3 高频页 | 漏洞页：统计卡可点击联动筛选、严重度/状态/污点/AI 结论改描边信号灯胶囊、编号/路径/规则等宽、位置 `L行:C列`、操作列收敛为「已修复/删除/更多」、移除无功能的配置面板、支持 URL severity 参数；AI 审计页：删除 4 块冗余状态瓦片、空态收敛为单一引导 + 快捷问题；登录页：仪器面板重设计（去粒子/光晕/扫描线/营销文案） | `pages/{Vulnerabilities,AIAudit,Login}.tsx`、`themes/loginStyles.ts` |
| 4 一致性 | 7 个管理页去双重 padding；vuln-ops 嵌入 chrome token 化（加载遮罩随皮肤，深色下不再白闪） | `pages/{ComponentRisk,TaskMonitor,SastRules,Settings,Repositories,RolePermissions,UserManagement,VulnOpsEmbed}.tsx` |

## 验收

- 前后对比截图：`docs/design-review/2026-09-10/`（改造前）与 `after/`（改造后）。
- 三套皮肤（经典浅色/科技深色/柔和浅色）均浏览器实测切换正常；服务端 per-user 皮肤偏好（`/api/users/me/ui-skin`）流程未动。
- `npm run build` 通过；`tsc` 无新增错误（Vulnerabilities.tsx 8→5，余为存量）。
- 路由、RBAC menuKey、API 字段与业务流程零变更；漏洞操作功能全部保留（已忽略/未处理移入「更多」下拉）。

## 三条关键体验改进

1. **仪表盘从假数据变真仪表**：原页硬编码 24 项目/126 漏洞 + 两块「图表占位区域」；现接真实统计（16 项目/109 任务/8033 漏洞），严重度分布图直读，高危数字一键直达高危筛选列表——安全负责人 2 次点击内进入处置现场。
2. **漏洞表格从彩色噪音变可扫读仪表**：实心红/橙胶囊改为描边信号灯（圆点+文字），编号/路径/规则等宽对齐，位置列 `L:C` 紧凑化，操作列 420px→200px；长时间扫读视觉负荷显著下降。
3. **框架从 SaaS 模板变仪器身份**：消除双 logo、蓝青渐变、假通知角标与营销化登录页；单一钢青品牌色 + 左侧 2px 选中刻度线 + 示波器网格签名，深浅皮肤同族切换，企业内部工作台的克制气质成立。
