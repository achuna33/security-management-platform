/**
 * Build bank-formal vulnerability report DOCX template.
 * Run from backend-java:
 *   NODE_PATH=../frontend/node_modules node scripts/build-report-template.cjs
 */
const fs = require("fs");
const path = require("path");
const {
  AlignmentType,
  BorderStyle,
  Document,
  Footer,
  Header,
  HeadingLevel,
  Packer,
  PageNumber,
  Paragraph,
  Table,
  TableCell,
  TableRow,
  TextRun,
  WidthType,
  ShadingType,
  VerticalAlign,
  PageBreak,
} = require("docx");

const outPath = path.join(__dirname, "../src/main/resources/templates/模版.docx");
const FONT = "宋体";
const FONT_HEI = "黑体";
const A4_W = 11906;
const A4_H = 16838;
const MARGIN = 1134;
const CONTENT_W = A4_W - MARGIN * 2;
const COLORS = {
  ink: "1F2937",
  muted: "666666",
  accent: "1F4D78",
  accentDark: "0B2545",
  labelFill: "F2F4F7",
  headerFill: "E8EEF5",
  border: "B8C2CC",
};
const thin = { style: BorderStyle.SINGLE, size: 8, color: COLORS.border };
const borders = { top: thin, bottom: thin, left: thin, right: thin };

function p(text, opts = {}) {
  const {
    bold = false,
    size = 24,
    font = FONT,
    align = AlignmentType.LEFT,
    spacingBefore = 0,
    spacingAfter = 120,
    color = COLORS.ink,
    heading,
    indent,
  } = opts;
  return new Paragraph({
    heading,
    alignment: align,
    spacing: { before: spacingBefore, after: spacingAfter, line: 360 },
    indent,
    children: [new TextRun({ text, bold, size, font, color })],
  });
}

function cell(text, width, opts = {}) {
  const {
    bold = false,
    fill,
    align = AlignmentType.LEFT,
    font = FONT,
    size = 20,
    color = COLORS.ink,
  } = opts;
  return new TableCell({
    borders,
    width: { size: width, type: WidthType.DXA },
    shading: fill ? { fill, type: ShadingType.CLEAR } : undefined,
    verticalAlign: VerticalAlign.CENTER,
    margins: { top: 100, bottom: 100, left: 120, right: 120 },
    children: [
      new Paragraph({
        alignment: align,
        spacing: { before: 0, after: 0, line: 300 },
        children: [new TextRun({ text, bold, size, font, color })],
      }),
    ],
  });
}

function labelValueRow(label, valuePlaceholder, w1 = 2200, w2 = CONTENT_W - 2200) {
  return new TableRow({
    children: [
      cell(label, w1, { bold: true, fill: COLORS.labelFill, color: COLORS.accentDark }),
      cell(valuePlaceholder, w2),
    ],
  });
}

function sectionTitle(text) {
  return p(text, {
    heading: HeadingLevel.HEADING_1,
    size: 32,
    font: FONT_HEI,
    bold: true,
    color: COLORS.accentDark,
    spacingBefore: 320,
    spacingAfter: 180,
  });
}

function subsectionTitle(text) {
  return p(text, {
    heading: HeadingLevel.HEADING_2,
    size: 27,
    font: FONT_HEI,
    bold: true,
    color: COLORS.accent,
    spacingBefore: 240,
    spacingAfter: 140,
  });
}

function detailTitle(text) {
  return p(text, {
    heading: HeadingLevel.HEADING_3,
    size: 24,
    font: FONT_HEI,
    bold: true,
    color: COLORS.accentDark,
    spacingBefore: 200,
    spacingAfter: 100,
  });
}

function spacer(after = 160) {
  return new Paragraph({ spacing: { after }, children: [] });
}

const col5 = Math.floor(CONTENT_W / 5);

const doc = new Document({
  styles: {
    default: { document: { run: { font: FONT, size: 24 } } },
    paragraphStyles: [
      {
        id: "Heading1",
        name: "Heading 1",
        basedOn: "Normal",
        next: "Normal",
        quickFormat: true,
        run: { size: 32, bold: true, font: FONT_HEI, color: COLORS.accentDark },
        paragraph: { spacing: { before: 320, after: 180, line: 360 }, outlineLevel: 0 },
      },
      {
        id: "Heading2",
        name: "Heading 2",
        basedOn: "Normal",
        next: "Normal",
        quickFormat: true,
        run: { size: 27, bold: true, font: FONT_HEI, color: COLORS.accent },
        paragraph: { spacing: { before: 240, after: 140, line: 340 }, outlineLevel: 1 },
      },
      {
        id: "Heading3",
        name: "Heading 3",
        basedOn: "Normal",
        next: "Normal",
        quickFormat: true,
        run: { size: 24, bold: true, font: FONT_HEI, color: COLORS.accentDark },
        paragraph: { spacing: { before: 200, after: 100, line: 320 }, outlineLevel: 2 },
      },
    ],
  },
  sections: [
    {
      properties: {
        page: {
          size: { width: A4_W, height: A4_H },
          margin: { top: MARGIN, right: MARGIN, bottom: MARGIN, left: MARGIN },
        },
      },
      headers: {
        default: new Header({
          children: [
            new Paragraph({
              alignment: AlignmentType.RIGHT,
              children: [
                new TextRun({
                  text: "内部资料 · 注意保密",
                  size: 18,
                  font: FONT,
                  color: COLORS.muted,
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
                new TextRun({ text: "第 ", size: 18, font: FONT }),
                new TextRun({ children: [PageNumber.CURRENT], size: 18, font: FONT }),
                new TextRun({ text: " 页 / 共 ", size: 18, font: FONT }),
                new TextRun({ children: [PageNumber.TOTAL_PAGES], size: 18, font: FONT }),
                new TextRun({ text: " 页", size: 18, font: FONT }),
              ],
            }),
          ],
        }),
      },
      children: [
        new Paragraph({ spacing: { before: 1000 }, children: [] }),
        p("内部资料  注意保密", {
          align: AlignmentType.CENTER,
          size: 22,
          color: COLORS.muted,
          spacingAfter: 520,
        }),
        p("${projectName}${systemVersion}", {
          align: AlignmentType.CENTER,
          size: 42,
          font: FONT_HEI,
          bold: true,
          color: COLORS.accentDark,
          spacingAfter: 260,
        }),
        p("${reportTitle}", {
          align: AlignmentType.CENTER,
          size: 38,
          font: FONT_HEI,
          bold: true,
          color: COLORS.ink,
          spacingAfter: 520,
        }),
        p("正式报告", {
          align: AlignmentType.CENTER,
          size: 24,
          font: FONT_HEI,
          bold: true,
          color: COLORS.accent,
          spacingAfter: 760,
        }),
        new Table({
          alignment: AlignmentType.CENTER,
          width: { size: 6500, type: WidthType.DXA },
          columnWidths: [2200, 4300],
          rows: [
            labelValueRow("报告编号", "${reportNo}", 2200, 4300),
            labelValueRow("发现类型", "${discoveryType}", 2200, 4300),
            labelValueRow("报告日期", "${time}", 2200, 4300),
            labelValueRow("测试时段", "${startTime} 至 ${endTime}", 2200, 4300),
            labelValueRow("文档版本", "${formatVersion}", 2200, 4300),
          ],
        }),
        new Paragraph({ children: [new PageBreak()] }),
        sectionTitle("文档控制"),
        subsectionTitle("版本记录"),
        new Table({
          width: { size: CONTENT_W, type: WidthType.DXA },
          columnWidths: [1800, 2200, CONTENT_W - 4000],
          rows: [
            new TableRow({
              children: [
                cell("版本", 1800, { bold: true, fill: COLORS.headerFill, align: AlignmentType.CENTER }),
                cell("日期", 2200, { bold: true, fill: COLORS.headerFill, align: AlignmentType.CENTER }),
                cell("说明", CONTENT_W - 4000, {
                  bold: true,
                  fill: COLORS.headerFill,
                  align: AlignmentType.CENTER,
                }),
              ],
            }),
            new TableRow({
              children: [
                cell("${formatVersion}", 1800, { align: AlignmentType.CENTER }),
                cell("${time}", 2200, { align: AlignmentType.CENTER }),
                cell("正式报告生成", CONTENT_W - 4000),
              ],
            }),
          ],
        }),
        spacer(220),
        subsectionTitle("使用声明"),
        p(
          "本报告基于测试时段内获取的系统、版本及漏洞信息生成，仅用于安全风险确认、整改跟踪和复测验证。报告内容不得用于与本次安全评估无关的用途。",
          { size: 24, indent: { firstLine: 480 }, spacingAfter: 160 }
        ),
        p(
          "报告中涉及的漏洞细节、测试过程、复现信息及修复建议均属于敏感信息，应按内部资料进行保存、传递和访问控制。",
          { size: 24, indent: { firstLine: 480 }, spacingAfter: 200 }
        ),
        new Paragraph({ children: [new PageBreak()] }),
        p("目录", {
          heading: HeadingLevel.HEADING_1,
          align: AlignmentType.CENTER,
          size: 32,
          font: FONT_HEI,
          bold: true,
          color: COLORS.accentDark,
        }),
        p("${mulu}", { size: 22, spacingAfter: 200 }),
        new Paragraph({ children: [new PageBreak()] }),
        sectionTitle("一、报告摘要"),
        subsectionTitle("1.1 基本信息"),
        new Table({
          width: { size: CONTENT_W, type: WidthType.DXA },
          columnWidths: [2200, CONTENT_W - 2200],
          rows: [
            labelValueRow("系统名称", "${projectName}"),
            labelValueRow("系统版本", "${systemVersion}"),
            labelValueRow("报告类型", "${reportTitle}"),
            labelValueRow("发现类型", "${discoveryType}"),
            labelValueRow("测试时段", "${startTime} 至 ${endTime}"),
            labelValueRow("报告编号", "${reportNo}"),
          ],
        }),
        spacer(160),
        subsectionTitle("1.2 审计结论"),
        p("${Conclusion}", { size: 24, indent: { firstLine: 480 }, spacingAfter: 200 }),
        subsectionTitle("1.3 风险概览"),
        p("${riskSummary}", { size: 24, indent: { firstLine: 480 }, spacingAfter: 160 }),
        new Table({
          width: { size: CONTENT_W, type: WidthType.DXA },
          columnWidths: [2200, CONTENT_W - 2200],
          rows: [
            labelValueRow("整体风险评级", "${riskLevel}"),
            labelValueRow("关键问题摘要", "${keyFindingSummary}"),
          ],
        }),
        spacer(160),
        subsectionTitle("1.4 漏洞统计"),
        p("${vulnSummary}", { size: 24, indent: { firstLine: 480 }, spacingAfter: 160 }),
        new Table({
          width: { size: CONTENT_W, type: WidthType.DXA },
          columnWidths: [col5, col5, col5, col5, col5],
          rows: [
            new TableRow({
              children: [
                cell("严重", col5, { bold: true, fill: COLORS.headerFill, align: AlignmentType.CENTER }),
                cell("高危", col5, { bold: true, fill: COLORS.headerFill, align: AlignmentType.CENTER }),
                cell("中危", col5, { bold: true, fill: COLORS.headerFill, align: AlignmentType.CENTER }),
                cell("低危", col5, { bold: true, fill: COLORS.headerFill, align: AlignmentType.CENTER }),
                cell("合计", col5, { bold: true, fill: COLORS.headerFill, align: AlignmentType.CENTER }),
              ],
            }),
            new TableRow({
              children: [
                cell("${criticalCount}", col5, { align: AlignmentType.CENTER }),
                cell("${highCount}", col5, { align: AlignmentType.CENTER }),
                cell("${mediumCount}", col5, { align: AlignmentType.CENTER }),
                cell("${lowCount}", col5, { align: AlignmentType.CENTER }),
                cell("${totalCount}", col5, { align: AlignmentType.CENTER, bold: true }),
              ],
            }),
          ],
        }),
        spacer(200),
        subsectionTitle("1.5 整改时限建议"),
        p("${remediationTimeline}", { size: 24, indent: { firstLine: 480 }, spacingAfter: 200 }),
        sectionTitle("二、测试说明"),
        subsectionTitle("2.1 测试范围与时段"),
        p(
          "本次针对系统「${projectName}」版本「${systemVersion}」开展${discoveryType}工作，测试时段为 ${startTime} 至 ${endTime}。",
          { size: 24, indent: { firstLine: 480 } }
        ),
        subsectionTitle("2.2 测试工具"),
        p("本次${discoveryType}使用的主要工具如下：", {
          size: 24,
          indent: { firstLine: 480 },
          spacingAfter: 120,
        }),
        p("${toolsSection}", { size: 22, spacingAfter: 200 }),
        sectionTitle("三、问题详述"),
        p("以下为本次发现的安全问题明细。风险等级定义见附录 A。", {
          size: 24,
          indent: { firstLine: 480 },
          spacingAfter: 200,
        }),
        detailTitle("${vulnIndex}. ${vulnName}"),
        new Table({
          width: { size: CONTENT_W, type: WidthType.DXA },
          columnWidths: [2200, CONTENT_W - 2200],
          rows: [
            labelValueRow("漏洞编号", "${vulnNo}"),
            labelValueRow("危害等级", "${vulnSeverity}"),
            labelValueRow("漏洞类型", "${vulnType}"),
            labelValueRow("发现时间", "${vulnDiscoveryDate}"),
          ],
        }),
        spacer(120),
        p("问题描述", { bold: true, size: 22, font: FONT_HEI, spacingAfter: 80 }),
        p("${problemDescription}", { size: 22, indent: { firstLine: 480 }, spacingAfter: 160 }),
        p("${processLabel}", { bold: true, size: 22, font: FONT_HEI, spacingAfter: 80 }),
        p("${vulContent}", { size: 22, indent: { firstLine: 480 }, spacingAfter: 160 }),
        p("修复建议", { bold: true, size: 22, font: FONT_HEI, spacingAfter: 80 }),
        p("${repairRemediation}", { size: 22, indent: { firstLine: 480 }, spacingAfter: 200 }),
        p("${VulnRest}", { size: 20, spacingAfter: 200 }),
        sectionTitle("四、测试结论与建议"),
        subsectionTitle("4.1 测试结论"),
        p("${Conclusion}", { size: 24, indent: { firstLine: 480 } }),
        subsectionTitle("4.2 整改建议"),
        p("${recommendation}", { size: 24, indent: { firstLine: 480 }, spacingAfter: 200 }),
        sectionTitle("附录 A 风险等级定义"),
        new Table({
          width: { size: CONTENT_W, type: WidthType.DXA },
          columnWidths: [1800, CONTENT_W - 1800],
          rows: [
            new TableRow({
              children: [
                cell("等级", 1800, { bold: true, fill: COLORS.headerFill, align: AlignmentType.CENTER }),
                cell("定义说明", CONTENT_W - 1800, {
                  bold: true,
                  fill: COLORS.headerFill,
                  align: AlignmentType.CENTER,
                }),
              ],
            }),
            new TableRow({
              children: [
                cell("严重", 1800, { bold: true, align: AlignmentType.CENTER }),
                cell(
                  "可直接导致系统被入侵、核心数据被破坏或大范围业务中断，须立即组织应急处置与修复。",
                  CONTENT_W - 1800
                ),
              ],
            }),
            new TableRow({
              children: [
                cell("高危", 1800, { bold: true, align: AlignmentType.CENTER }),
                cell(
                  "可导致系统被控制、重要数据泄露或关键业务功能被篡改，建议紧急修复。",
                  CONTENT_W - 1800
                ),
              ],
            }),
            new TableRow({
              children: [
                cell("中危", 1800, { bold: true, align: AlignmentType.CENTER }),
                cell(
                  "可能导致部分敏感信息泄露、权限绕过或一定范围的业务影响，应纳入限期整改。",
                  CONTENT_W - 1800
                ),
              ],
            }),
            new TableRow({
              children: [
                cell("低危", 1800, { bold: true, align: AlignmentType.CENTER }),
                cell(
                  "存在轻微安全隐患或信息暴露，一般不直接造成重大安全事件，建议按计划修复。",
                  CONTENT_W - 1800
                ),
              ],
            }),
          ],
        }),
        spacer(200),
        sectionTitle("附录 B 风险值说明（精简）"),
        p("漏洞风险值 = 影响范围系数 F × 漏洞系数 Y × 系统重要性系数 I。", {
          size: 22,
          indent: { firstLine: 480 },
        }),
        p(
          "影响范围系数 F：大（3）/ 中（2）/ 小（1），按可获取数据量、敏感程度及影响用户范围判定。",
          { size: 22, indent: { firstLine: 480 } }
        ),
        p(
          "漏洞系数 Y：权限获取类（20）、数据获取类（8）、非法访问类（6）、业务缺陷类（5）、暴力破解类（4）、客户端攻击类（3）、信息泄露类（3）、辅助攻击类（1）。其中权限获取类、暴力破解类、辅助攻击类的 F 固定为 1。",
          { size: 22, indent: { firstLine: 480 } }
        ),
        p("系统重要性系数 I：核心应用系统（4）、普通应用系统（2）、边缘应用系统（1）。", {
          size: 22,
          indent: { firstLine: 480 },
        }),
        p(
          "分级参考：高风险 风险值＞18；中风险 6≤风险值≤18；轻风险 风险值＜6。具体处置以附录 A 等级及行方安全管理要求为准。",
          { size: 22, indent: { firstLine: 480 }, spacingAfter: 200 }
        ),
      ],
    },
  ],
});

Packer.toBuffer(doc).then((buf) => {
  fs.writeFileSync(outPath, buf);
  console.log("Wrote", outPath, `(${buf.length} bytes)`);
});
