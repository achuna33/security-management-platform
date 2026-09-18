import fs from "fs";
import {
  AlignmentType,
  BorderStyle,
  Document,
  Footer,
  Header,
  HeadingLevel,
  LevelFormat,
  Packer,
  PageNumber,
  Paragraph,
  Table,
  TableCell,
  TableRow,
  TextRun,
  WidthType,
  convertInchesToTwip,
} from "docx";

const FONT = "Microsoft YaHei";
const BLUE = "1F4E79";
const LIGHT = "D6E3F0";
const ROW_ALT = "F5F8FC";

const thin = {
  top: { style: BorderStyle.SINGLE, size: 4, color: "B0B0B0" },
  bottom: { style: BorderStyle.SINGLE, size: 4, color: "B0B0B0" },
  left: { style: BorderStyle.SINGLE, size: 4, color: "B0B0B0" },
  right: { style: BorderStyle.SINGLE, size: 4, color: "B0B0B0" },
};

function p(text, opts = {}) {
  return new Paragraph({
    spacing: { after: 120, line: 312 },
    ...opts,
    children: [
      new TextRun({
        text,
        font: FONT,
        size: opts.size || 21,
        bold: opts.bold,
        color: opts.color,
        italics: opts.italics,
      }),
    ],
  });
}

function h1(text) {
  return new Paragraph({
    heading: HeadingLevel.HEADING_1,
    spacing: { before: 360, after: 180 },
    children: [new TextRun({ text, font: FONT, size: 32, bold: true, color: BLUE })],
  });
}

function h2(text) {
  return new Paragraph({
    heading: HeadingLevel.HEADING_2,
    spacing: { before: 280, after: 120 },
    children: [new TextRun({ text, font: FONT, size: 26, bold: true, color: BLUE })],
  });
}

function h3(text) {
  return new Paragraph({
    heading: HeadingLevel.HEADING_3,
    spacing: { before: 200, after: 100 },
    children: [new TextRun({ text, font: FONT, size: 22, bold: true, color: "2E75B6" })],
  });
}

function bullet(text, ref = "bullets") {
  return new Paragraph({
    numbering: { reference: ref, level: 0 },
    spacing: { after: 80, line: 300 },
    children: [new TextRun({ text, font: FONT, size: 21 })],
  });
}

function quote(text) {
  return new Paragraph({
    spacing: { before: 120, after: 160 },
    indent: { left: 360 },
    border: {
      left: { style: BorderStyle.SINGLE, size: 24, color: BLUE, space: 12 },
    },
    children: [new TextRun({ text, font: FONT, size: 21, italics: true, color: "333333" })],
  });
}

function cell(text, { header = false, width = 1800, center = false, fill } = {}) {
  return new TableCell({
    borders: thin,
    width: { size: width, type: WidthType.DXA },
    shading: fill || header ? { fill: header ? LIGHT : fill } : undefined,
    verticalAlign: "center",
    children: [
      new Paragraph({
        alignment: center || header ? AlignmentType.CENTER : AlignmentType.LEFT,
        spacing: { before: 40, after: 40 },
        children: [
          new TextRun({
            text: String(text ?? ""),
            font: FONT,
            size: header ? 18 : 17,
            bold: header,
            color: header ? BLUE : "222222",
          }),
        ],
      }),
    ],
  });
}

function table(headers, rows, widths) {
  const w = widths || headers.map(() => Math.floor(9026 / headers.length));
  return new Table({
    width: { size: 9026, type: WidthType.DXA },
    columnWidths: w,
    rows: [
      new TableRow({
        children: headers.map((h, i) => cell(h, { header: true, width: w[i], center: true })),
      }),
      ...rows.map(
        (r, idx) =>
          new TableRow({
            children: r.map((c, i) =>
              cell(c, { width: w[i], fill: idx % 2 === 1 ? ROW_ALT : undefined })
            ),
          })
      ),
    ],
  });
}

function metaRow(k, v) {
  return new TableRow({
    children: [
      cell(k, { header: true, width: 2400 }),
      cell(v, { width: 6626 }),
    ],
  });
}

const children = [
  // Cover
  new Paragraph({ spacing: { before: 1200 }, children: [] }),
  new Paragraph({
    alignment: AlignmentType.CENTER,
    spacing: { after: 200 },
    children: [new TextRun({ text: "安全综合管理平台", font: FONT, size: 48, bold: true, color: BLUE })],
  }),
  new Paragraph({
    alignment: AlignmentType.CENTER,
    spacing: { after: 400 },
    children: [new TextRun({ text: "系统设计说明书", font: FONT, size: 40, bold: true, color: BLUE })],
  }),
  new Paragraph({
    alignment: AlignmentType.CENTER,
    spacing: { after: 200 },
    children: [new TextRun({ text: "面向管理层 · 产品定位与治理闭环", font: FONT, size: 24, color: "666666" })],
  }),
  new Paragraph({
    alignment: AlignmentType.CENTER,
    spacing: { after: 600 },
    children: [new TextRun({ text: "SCA · AI+代码审计 · 漏洞管理平台", font: FONT, size: 22, color: "2E75B6" })],
  }),
  new Table({
    width: { size: 9026, type: WidthType.DXA },
    columnWidths: [2400, 6626],
    rows: [
      metaRow("文档版本", "V1.0"),
      metaRow("编制日期", "2026-09-01"),
      metaRow("主要读者", "管理层（分管领导、安全治理负责人、研发管理、应用安全团队负责人）"),
      metaRow("文档性质", "产品定位与系统设计说明（对齐现行能力与建设路线）"),
      metaRow("覆盖范围", "SCA · AI+代码审计 · 漏洞管理平台及系统间闭环"),
    ],
  }),
  new Paragraph({ children: [], pageBreakBefore: true }),

  h1("文档导读"),
  p("本文面向管理层决策与治理视角编写，回答四个问题："),
  bullet("为什么建：应用安全从“上线前抽检”升级为持续闭环的必要性。"),
  bullet("建什么：三大能力柱（SCA、AI+代码审计、漏洞管理）各自解决什么问题、如何分工。"),
  bullet("怎么转：漏洞从发现到关闭如何跨系统流转，责任、时限、证据如何固化。"),
  bullet("管什么：管理层可看哪些指标、如何考核、如何推进建设节奏。"),
  p("技术实现细节（接口字段、引擎算法、库表 DDL）以附录形式摘要，详细工程文档见仓库内分模块设计材料。"),

  h1("1. 建设背景与平台定位"),
  h2("1.1 现状痛点（没有闭环时）"),
  p("在缺少统一平台时，漏洞往往只是“风险消息”，难以形成组织级治理："),
  table(
    ["痛点", "典型表现", "管理后果"],
    [
      ["发现分散", "SAST、SCA、渗透、监控各自出结果；Excel/邮件/聊天难汇总", "高危漏洞漏管、口径不一"],
      ["通报低效", "系统负责人、开发、安全口径不一致；优先级靠争论", "沟通成本高、响应慢"],
      ["整改不可度量", "修复过程、延期/忽略、复测证据分散", "超期难发现、关闭率不可信"],
      ["证据不完整", "问询时难以按系统回溯发现—确认—修复—验证全过程", "合规与内控风险"],
    ],
    [1600, 4200, 3226]
  ),

  h2("1.2 平台核心价值主张"),
  quote("平台价值不止“扫出漏洞”，更在于：通报、分派、整改、复测、留痕和度量。"),
  p("平台把“发现结果”转换为“治理任务”，最终形成："),
  bullet("风险可见：多来源统一入账"),
  bullet("责任可追：系统、战队、负责人、处理人可定位"),
  bullet("时限可控：SLA、延期审批、超期提醒"),
  bullet("证据可查：复测附件、报告、操作日志"),
  bullet("治理可考核：按系统/战队/等级/来源输出关闭率与超期趋势"),

  h2("1.3 产品定位一句话"),
  p(
    "安全综合管理平台 = 以 AI 代码审计（含 SAST）为主入口，叠加 SCA 组件风险与漏洞运营台账，贯通「发现 → 确认 → 通报 → 分派 → 整改 → 复测 → 关闭」的应用安全治理平台。"
  ),

  h2("1.4 建设目标分层"),
  table(
    ["层级", "目标", "说明"],
    [
      ["检测层", "持续发现代码缺陷与组件 CVE", "内置 SAST、污点追踪、SCA、可选 AI 复核"],
      ["运营层", "统一台账与生命周期管理", "多来源入账、状态机、审批、SLA、复测"],
      ["治理层", "组织协同与可视化度量", "战队/系统主数据、角色权限、报表与趋势"],
      ["工程层", "可嵌入研发流水线", "CI 扫描门禁、Webhook、同机一体化部署"],
    ],
    [1600, 2800, 4626]
  ),

  h1("2. 总体架构（管理层视图）"),
  h2("2.1 三大能力柱与价值分工"),
  p("三大能力围绕同一条漏洞链路分工：SCA 与 AI+代码审计负责“发现与判断”，漏洞管理平台负责“通报与整改闭环”。"),
  table(
    ["治理环节", "SCA", "AI+代码审计", "漏洞管理平台", "输出价值"],
    [
      ["发现", "识别组件与 CVE", "识别代码缺陷与调用链", "接收多来源漏洞", "风险入口统一"],
      ["判断", "判断版本是否受影响", "AI 复核真实性与建议", "按等级/系统/来源归类", "减少误报噪音"],
      ["通报", "输出组件升级建议", "输出代码修复建议", "编号、责任人、SLA", "责任明确"],
      ["整改", "依赖升级后复扫", "代码修改后复扫", "跟踪待修复/待验证/关闭", "进度可控"],
      ["复盘", "组件风险趋势", "扫描与 AI 结论沉淀", "报表、附件、审批、报告", "证据完整"],
    ],
    [1400, 1800, 2000, 2200, 1626]
  ),

  h2("2.2 部署与集成形态（现行）"),
  table(
    ["子系统", "定位", "典型访问"],
    [
      ["AICodeaudit", "主系统：SAST / SCA / AI 审计 / 研发资产", "统一门户入口"],
      ["漏洞运营子系统", "台账 / SLA / 审批 / 报告 / 弱口令等", "主系统侧栏嵌入，或独立访问"],
    ],
    [2200, 3600, 3226]
  ),
  p("同机集成要点：共享登录态（JWT SSO）；系统主数据与已确认漏洞通过集成令牌同步；生产推荐 Docker 一体部署，远期支持 Kubernetes 审计节点扩容。"),

  h2("2.3 技术栈摘要（供决策参考）"),
  table(
    ["层次", "选型"],
    [
      ["前端", "React + Ant Design（双 SPA）"],
      ["后端", "Spring Boot（双控制面）"],
      ["数据", "MySQL 8（业务双库）+ Neo4j（调用图）"],
      ["AI", "Dify（RAG 知识库 + Chat 工作流）"],
      ["重计算", "Java/Go/PHP 分析 Worker、Security Agent"],
      ["交付", "Docker Compose；离线安装包；License 授权"],
    ],
    [2200, 6826]
  ),
  p("管理层只需把握：统一门户 + 双子系统 + 共享身份与同步链路。"),

  h1("3. 业务闭环设计（核心）"),
  h2("3.1 主流程：发现 → 关闭"),
  table(
    ["步骤", "动作", "主要角色", "平台落点"],
    [
      ["1.发现", "SAST/SCA/渗透/监控等产生结果", "安全/自动化", "扫描结果、导入、同步"],
      ["2.确认", "AI 复核 + 人工确认有效性", "安全", "AI 结论、台账确认"],
      ["3.通报", "统一编号、等级、系统归属", "安全", "漏洞台账建单"],
      ["4.分派", "责任人/处理人/SLA", "安全/系统负责人", "指派、SLA 策略"],
      ["5.整改", "修复方案与进度", "开发", "状态「修复中」、备注附件"],
      ["6.复测", "验证结果与证据", "安全", "待验证 → 复测记录"],
      ["7.关闭", "归档与趋势复盘", "安全/管理", "已关闭、报告、看板"],
    ],
    [1200, 2800, 2200, 2826]
  ),
  quote("闭环关键：每个状态变化沉淀为平台记录，而不是散落在邮件、聊天和 Excel 中。"),

  h2("3.2 状态机与管理动作"),
  table(
    ["状态", "含义", "管理动作"],
    [
      ["待修复", "已确认进入整改池", "自动关联系统与负责人"],
      ["修复中", "开发处理中", "更新进度、可持续跟踪"],
      ["待验证", "已提交复测材料", "安全复测"],
      ["已关闭", "复测通过归档", "进入报告与趋势"],
      ["已忽略", "经审批接受例外", "理由与附件留痕"],
    ],
    [1600, 3000, 4426]
  ),
  p("例外也必须进流程："),
  bullet("延期申请：说明原因与计划；审批通过后更新 SLA，禁止口头“挂起”。"),
  bullet("忽略/接受风险：误报、业务接受风险、环境不可达等；理由与操作者完整留痕。"),
  bullet("复测证据：截图、文档、报告统一归档，监管问询可按系统/漏洞回溯。"),

  h2("3.3 系统间任务流转"),
  bullet("研发提交版本/代码，或发布准入触发扫描。"),
  bullet("AICodeaudit 创建扫描任务并执行 SAST + SCA。"),
  bullet("AI 审计确认（误报压降 / 证据补齐）。"),
  bullet("同步去重写入漏洞管理平台台账，完成通报、分派、SLA。"),
  bullet("开发整改后复测：通过归档，失败回退修复中。"),
  p("流转价值：发现自动入账 → 通报责任到人 → SLA 全程可追踪 → 复测证据留痕 → 管理视角可度量。"),

  h2("3.4 系统主数据的战略意义"),
  p("漏洞能否闭环，关键是能按系统定位负责人、源码仓库、活跃漏洞和待审需求。"),
  table(
    ["价值点", "说明"],
    [
      ["通报能到人", "系统负责人、战队、子系统信息统一维护"],
      ["整改能定位", "源码仓库地址与代码审计任务关联"],
      ["风险能汇总", "活跃漏洞、待审需求按系统聚合，形成系统风险画像"],
    ],
    [2200, 6826]
  ),
  p("主数据支持 Excel 批量导入（战队、系统/子系统、负责人、仓库地址、是否面向互联网等）。"),

  h1("4. 能力蓝图（按模块详述）"),
  h2("4.1 能力全景"),
  table(
    ["域", "模块", "对管理层的意义"],
    [
      ["总览", "仪表盘、AI 审计入口", "一眼看覆盖率、任务量、高危态势"],
      ["发现", "扫描漏洞、组件风险、多语言 Worker", "持续发现代码与供应链风险"],
      ["确认", "AI 复核、人工缺陷审计", "压降误报，提高通报质量"],
      ["运营", "漏洞台账、审批、SLA、复测、报告", "组织级整改闭环"],
      ["扩展发现", "弱口令、渗透/监控导入", "多来源统一治理"],
      ["资产", "战队、应用系统、主机、代码仓库", "责任与资产底座"],
      ["协同", "需求评审、事项、审计任务", "左移到需求与测试阶段"],
      ["治理", "用户角色权限、设置、操作日志", "最小权限与可审计"],
      ["工程", "CI 门禁、Webhook、License", "嵌入流水线与商业交付"],
    ],
    [1600, 3200, 4226]
  ),

  h2("4.2 SCA：组件风险管理"),
  p("要解决：开源组件资产不清、版本是否受 CVE 影响难判断、组件风险难进入整改闭环。"),
  bullet("按组件名称、CVE/漏洞编号、版本号查询风险。"),
  bullet("项目扫描可自动提取依赖并匹配漏洞情报（本地库 + OSV 等）。"),
  bullet("组件漏洞可作为 SCA 来源同步至漏洞台账。"),
  bullet("组件扫描失败不阻断 SAST 主流程（软失败）。"),
  p("管理价值：补齐供应链风险入口；升级后可复扫验证；支撑组件风险趋势复盘。"),

  h2("4.3 AI+代码审计：发现与智能判断"),
  h3("4.3.1 内置 SAST 主路径"),
  p("推荐顺序：项目配置与代码获取 → 自动化代码审计 →（可选）构建 RAG 知识库 → AI 缺陷审计。"),
  bullet("调用图构建：方法级调用关系写入 Neo4j。"),
  bullet("规则匹配：按 Sink 模式多跳匹配候选链。"),
  bullet("污点追踪：验证不可信数据是否真正传到危险点，降低噪音。"),
  bullet("结果落库：扫描快照 + 运营台账跨扫描保留处置状态。"),
  p("说明：CodeQL 为实验性接入，当前不建议作为生产主扫描引擎。"),

  h3("4.3.2 AI 审计与知识库"),
  table(
    ["能力", "说明"],
    [
      ["RAG 知识库", "对接 Dify Dataset，增强审计上下文"],
      ["批量/单条 AI 审计", "基于调用链判定是否真实漏洞，并给修复建议"],
      ["过程留痕", "对话历史与审计日志可回看，便于质控"],
      ["模型配置", "系统设置中配置模型与 Endpoint"],
    ],
    [2400, 6626]
  ),
  p("管理价值：把安全专家的“读代码确认”规模化；减少误报通报；沉淀可复核的 AI 结论。高危结论仍建议安全人员终审。"),

  h3("4.3.3 多语言与高精度扩展"),
  p("通过 Worker/Agent 扩展：Java 深度分析、Go/PHP 分析、AI Reviewer、可选动态 Verifier（宜隔离部署）。远期可按任务类型独立扩缩容。"),

  h2("4.4 漏洞管理平台：统一台账与整改闭环"),
  h3("4.4.1 统一发现来源"),
  p("支持代码审计、SCA、渗透测试、监控分析、漏洞扫描、手工录入/文档导入等。价值落点：从“结果散落”变成“组织级台账”。"),
  h3("4.4.2 主要工作区"),
  table(
    ["工作区", "功能", "管理意义"],
    [
      ["安全人员", "漏洞管理、审批、审计任务、弱口令、报告", "风险质量与闭环推进"],
      ["需求人员", "需求评审、分类分级知识库、资产/战队", "安全左移与责任底座"],
      ["开发人员", "我的漏洞", "聚焦待办，降低噪音"],
      ["平台管理", "用户角色、规则库、集成通知、操作日志", "治理与合规"],
    ],
    [1800, 3600, 3626]
  ),
  h3("4.4.3 SLA、通知与报告"),
  bullet("SLA 策略按等级约束修复时限。"),
  bullet("超期邮件提醒（SMTP 可在平台配置）。"),
  bullet("台账导出与正式 DOCX 审计报告，支撑监管材料。"),

  h2("4.5 权限与组织治理"),
  table(
    ["层级", "控制什么", "示例"],
    [
      ["菜单权限", "能不能看到入口", "漏洞管理、报告"],
      ["动作权限", "能不能执行高风险操作", "导入、导出、删除、审批、关闭"],
      ["数据范围", "能看哪些战队/系统数据", "按战队授权、系统负责人"],
      ["资源/流程", "流程中角色与状态约束", "仅处理人可提交验证"],
      ["发现来源可见性", "能看哪些来源类型", "仅代码审计/仅渗透等"],
    ],
    [2000, 3000, 4026]
  ),
  p("原则：最小权限；后端强制鉴权；默认系统负责人、安全角色、管理员可见，流转经过的处理人获得查看权。"),

  h1("5. 角色与协同模型"),
  table(
    ["角色", "平台上做什么", "管理层期望结果"],
    [
      ["安全人员", "发现、确认、通报、复测、审批、出报告", "风险质量与闭环推进"],
      ["系统负责人/开发", "接收通报、评估影响、整改、提交验证", "按时修复、证据齐全"],
      ["管理层", "看高危、SLA 超期、关闭率、系统/战队趋势", "可考核、可追责、可汇报"],
    ],
    [2200, 3400, 3426]
  ),
  p("协同原则："),
  bullet("发现可以自动化，通报必须可追责。"),
  bullet("例外必须审批，禁止口头挂起。"),
  bullet("复测不过不关单。"),
  bullet("指标来自平台数据，不靠手工报表拼接。"),

  h1("6. 管理层驾驶舱：建议关注指标"),
  h2("6.1 风险态势"),
  table(
    ["指标", "口径建议", "用途"],
    [
      ["活跃高危/严重漏洞数", "未关闭且等级为高/严重", "当日风险水位"],
      ["面向互联网系统高危数", "互联网暴露 × 高等级", "优先盯防"],
      ["新增漏洞数（周/月）", "按发现时间", "发现强度"],
      ["来源结构", "SAST/SCA/渗透/监控占比", "能力覆盖是否偏科"],
    ],
    [2800, 3200, 3026]
  ),
  h2("6.2 整改效能"),
  table(
    ["指标", "口径建议", "用途"],
    [
      ["关闭率", "周期内关闭/应关闭", "整体治理效果"],
      ["SLA 超期率", "超期未关闭/应管漏洞", "推动力"],
      ["平均修复时长", "确认 → 关闭", "效率"],
      ["复测一次通过率", "首次复测通过占比", "修复质量"],
    ],
    [2800, 3200, 3026]
  ),
  h2("6.3 检测与质量"),
  table(
    ["指标", "口径建议", "用途"],
    [
      ["扫描覆盖率", "近 N 日有扫描的系统占比", "覆盖盲区"],
      ["AI 审计覆盖率", "已 AI 复核/待确认缺陷", "确认产能"],
      ["误报率", "忽略审批通过占比", "规则与 AI 调优"],
    ],
    [2800, 3200, 3026]
  ),
  p("建议按战队、系统、发现来源、危害等级交叉下钻；对长期超期系统建立约谈/考核清单。"),

  h1("7. 数据与安全设计（决策摘要）"),
  h2("7.1 数据分层"),
  table(
    ["层", "内容", "用途"],
    [
      ["扫描快照层", "每次任务的 SAST/SCA 结果", "可复现当次扫描"],
      ["发现台账层", "跨扫描持久的运营状态、负责人、备注", "重扫不丢处置结论"],
      ["运营台账层", "统一编号与生命周期", "组织级闭环"],
      ["主数据层", "战队、系统、仓库、资产", "责任与画像"],
      ["证据层", "附件、报告、AI 对话、操作日志", "审计与监管"],
    ],
    [2000, 3600, 3426]
  ),
  h2("7.2 安全控制要点"),
  bullet("统一身份 JWT；集成同步使用独立令牌，生产禁止默认口令。"),
  bullet("授权：菜单 ≠ 动作 ≠ 数据范围。"),
  bullet("附件类型与大小限制；生产 License 验签。"),
  bullet("密钥、SMTP、集成 Token 纳入配置与密钥管理实践。"),
  h2("7.3 已知建设债（已有专项方案）"),
  bullet("漏洞领域模型继续解耦。"),
  bullet("数据库迁移机制统一，避免环境表结构漂移。"),
  bullet("同步链路增强重试、冲突处理与可观测性。"),
  bullet("列表与审批查询性能治理。"),

  h1("8. 部署与交付方式"),
  table(
    ["场景", "建议"],
    [
      ["演示/试点", "Docker Standalone 同机一体（主系统内嵌漏洞运营）"],
      ["完整能力", "Compose：AICodeaudit + Dify + 漏洞运营"],
      ["研发联调", "脚本一键启双前端双后端"],
      ["离线环境", "离线安装包 / Native 打包交付"],
    ],
    [2400, 6626]
  ),
  p("运维边界：控制面（双后端 API、门户、认证）/ 计算面（Worker、AI Reviewer、可选 Verifier）/ 数据面（MySQL、Neo4j、制品与附件）。"),

  h1("9. 建设收益与推进路线"),
  h2("9.1 建设收益"),
  bullet("风险更早暴露：多来源统一入账，避免高危散落在报告和聊天记录中。"),
  bullet("通报更准确：系统、负责人、等级、CVE、修复建议统一，降低沟通成本。"),
  bullet("整改更可控：SLA、状态、延期/忽略审批、复测结果全流程留痕。"),
  bullet("管理更可量化：按系统、战队、来源、等级输出关闭率与超期情况，支撑考核与监管材料。"),

  h2("9.2 建议推进节奏"),
  table(
    ["阶段", "目标", "管理抓手"],
    [
      ["第一阶段", "最小闭环：发现/通报+分派+SLA+复测归档", "试点战队与关键系统；每周看超期清单"],
      ["第二阶段", "质量与自动化：AI 确认、CI 门禁、组件全覆盖", "覆盖率与误报率双指标"],
      ["第三阶段", "组织度量：驾驶舱指标固化、考核挂钩", "月度治理例会"],
      ["第四阶段", "弹性扩展：审计节点集群、队列化、对象存储、HA", "高峰扫描不堵、任务不丢"],
    ],
    [1800, 3600, 3626]
  ),

  h1("10. 风险、边界与决策建议"),
  h2("10.1 使用边界"),
  table(
    ["事项", "建议立场"],
    [
      ["CodeQL", "实验能力，非生产主引擎"],
      ["AI 结论", "辅助确认，高危仍需安全人员终审"],
      ["默认口令/默认集成 Token", "生产严禁；安装时强制生成"],
      ["动态验证 Verifier", "默认隔离，按需开启"],
    ],
    [3200, 5826]
  ),
  h2("10.2 组织配套（比工具更关键）"),
  bullet("明确系统负责人与战队台账维护责任人。"),
  bullet("明确高危漏洞 SLA 与超期升级路径（安全 → 研发负责人 → 分管领导）。"),
  bullet("明确忽略/延期必须审批，纳入合规抽查。"),
  bullet("将关闭率、超期率纳入阶段性考核，而不是一次性项目验收。"),
  h2("10.3 三条决策建议"),
  bullet("先闭环、再做大：试点系统做到发现必入账、入账必到人、到人必有时限、关闭必有证据。"),
  bullet("把主数据当基础设施投资：系统/战队档案不完整，再强的扫描也通报不到人。"),
  bullet("用指标开会，而不是用感觉开会：例会固定看高危水位、超期 Top、关闭率趋势。"),

  h1("11. 附录"),
  h2("附录 A. 主系统菜单结构"),
  p("总览：仪表盘、AI 审计。审计与扫描：扫描漏洞、漏洞运营（嵌入）、组件风险。研发资产：代码仓库、关系图查询、SAST 规则。身份与权限：用户与权限（用户/角色与授权/登录日志）。应用组织：应用列表、战队。运维与配置：运维监控、平台设置、环境变量。平台设置分组：平台基础 / 扫描引擎 / AI 审计 / 集成与凭证 / 日志与运维。"),
  h2("附录 B. 漏洞运营菜单结构"),
  p("工作台；安全人员工作区；需求人员工作区；开发人员「我的漏洞」；公共协作；平台管理（用户、角色、安全规则库、业务规则、集成与通知、操作日志）。"),
  h2("附录 C. 关键工程文档索引"),
  table(
    ["主题", "路径"],
    [
      ["同机集成部署", "docs/same-machine-integration.md"],
      ["审计节点集群", "docs/审计节点集群部署方案.md"],
      ["代码审计全流程", "AICodeaudit/docs/code-audit-full-flow.md"],
      ["漏洞运营闭环", "AICodeaudit/docs/vulnerability-ops-closed-loop-design.md"],
      ["组件扫描集成", "AICodeaudit/docs/component-scan-integration-design.md"],
      ["漏洞平台优化", "code-audit-report-system/docs/漏洞管理平台优化设计方案.md"],
      ["权限五层模型", "code-audit-report-system/docs/漏洞管理平台权限管理优化设计方案.md"],
      ["产品汇报 PPT", "安全综合管理平台-系统价值与流转流程-系统间任务流转-含漏洞平台截图版.pptx"],
    ],
    [2800, 6226]
  ),
  h2("附录 D. 术语表"),
  table(
    ["术语", "含义"],
    [
      ["SAST", "静态应用安全测试，对源码/字节码做缺陷发现"],
      ["SCA", "软件成分分析，发现开源组件及已知 CVE"],
      ["污点追踪", "判断不可信输入是否流向危险函数"],
      ["调用图", "方法间调用关系图，支撑链路分析与 AI 上下文"],
      ["RAG", "检索增强生成，用知识库提升 AI 回答质量"],
      ["SLA", "此处指漏洞修复时限约束"],
      ["Finding Registry", "跨扫描持久的漏洞运营台账层"],
      ["SSO", "单点登录，主系统与漏洞运营共享登录态"],
    ],
    [2400, 6626]
  ),
  h2("附录 E. 修订记录"),
  table(
    ["版本", "日期", "说明"],
    [["V1.0", "2026-09-01", "首版：面向管理层的系统设计说明书，对齐现行双子系统能力与汇报材料"]],
    [1400, 2000, 5626]
  ),
  new Paragraph({
    spacing: { before: 400 },
    alignment: AlignmentType.CENTER,
    children: [new TextRun({ text: "— 正文结束 —", font: FONT, size: 20, color: "888888" })],
  }),
];

const doc = new Document({
  styles: {
    default: { document: { run: { font: FONT, size: 21 } } },
    paragraphStyles: [
      {
        id: "Heading1",
        name: "Heading 1",
        basedOn: "Normal",
        next: "Normal",
        quickFormat: true,
        run: { size: 32, bold: true, font: FONT, color: BLUE },
        paragraph: { spacing: { before: 360, after: 180 }, outlineLevel: 0 },
      },
      {
        id: "Heading2",
        name: "Heading 2",
        basedOn: "Normal",
        next: "Normal",
        quickFormat: true,
        run: { size: 26, bold: true, font: FONT, color: BLUE },
        paragraph: { spacing: { before: 280, after: 120 }, outlineLevel: 1 },
      },
      {
        id: "Heading3",
        name: "Heading 3",
        basedOn: "Normal",
        next: "Normal",
        quickFormat: true,
        run: { size: 22, bold: true, font: FONT, color: "2E75B6" },
        paragraph: { spacing: { before: 200, after: 100 }, outlineLevel: 2 },
      },
    ],
  },
  numbering: {
    config: [
      {
        reference: "bullets",
        levels: [
          {
            level: 0,
            format: LevelFormat.BULLET,
            text: "•",
            alignment: AlignmentType.LEFT,
            style: { paragraph: { indent: { left: 720, hanging: 360 } } },
          },
        ],
      },
    ],
  },
  sections: [
    {
      properties: {
        page: {
          size: { width: 11906, height: 16838 },
          margin: {
            top: convertInchesToTwip(0.85),
            bottom: convertInchesToTwip(0.85),
            left: convertInchesToTwip(0.9),
            right: convertInchesToTwip(0.9),
          },
        },
      },
      headers: {
        default: new Header({
          children: [
            new Paragraph({
              alignment: AlignmentType.RIGHT,
              children: [
                new TextRun({
                  text: "安全综合管理平台 · 系统设计说明书（管理层版）",
                  font: FONT,
                  size: 16,
                  color: "888888",
                }),
              ],
            }),
          ],
        }),
      },
      footers: {
        default: new Footer({
          children: [
            new Paragraph({
              alignment: AlignmentType.CENTER,
              children: [
                new TextRun({ text: "第 ", font: FONT, size: 16, color: "666666" }),
                new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 16, color: "666666" }),
                new TextRun({ text: " 页", font: FONT, size: 16, color: "666666" }),
              ],
            }),
          ],
        }),
      },
      children,
    },
  ],
});

const out = new URL("./安全综合管理平台-系统设计说明书.docx", import.meta.url);
const buffer = await Packer.toBuffer(doc);
fs.writeFileSync(out, buffer);
console.log("Wrote", out.pathname);
