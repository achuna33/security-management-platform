package com.codeaudit.code_audit_backend.export.report;

import org.apache.poi.xddf.usermodel.XDDFLineProperties;
import org.apache.poi.xddf.usermodel.XDDFNoFillProperties;
import org.apache.poi.xddf.usermodel.XDDFSolidFillProperties;
import org.apache.poi.xddf.usermodel.chart.AxisPosition;
import org.apache.poi.xddf.usermodel.chart.BarDirection;
import org.apache.poi.xddf.usermodel.chart.BarGrouping;
import org.apache.poi.xddf.usermodel.chart.ChartTypes;
import org.apache.poi.xddf.usermodel.chart.LegendPosition;
import org.apache.poi.xddf.usermodel.chart.XDDFBarChartData;
import org.apache.poi.xddf.usermodel.chart.XDDFCategoryAxis;
import org.apache.poi.xddf.usermodel.chart.XDDFChartData;
import org.apache.poi.xddf.usermodel.chart.XDDFChartLegend;
import org.apache.poi.xddf.usermodel.chart.XDDFDataSourcesFactory;
import org.apache.poi.xddf.usermodel.chart.XDDFTitle;
import org.apache.poi.xddf.usermodel.chart.XDDFValueAxis;
import org.apache.poi.xwpf.usermodel.XWPFChart;
import org.apache.poi.xwpf.usermodel.XWPFDocument;
import org.apache.poi.xwpf.usermodel.XWPFRun;
import org.openxmlformats.schemas.drawingml.x2006.chart.CTBarChart;
import org.openxmlformats.schemas.drawingml.x2006.chart.CTBarSer;
import org.openxmlformats.schemas.drawingml.x2006.chart.CTCatAx;
import org.openxmlformats.schemas.drawingml.x2006.chart.CTChartSpace;
import org.openxmlformats.schemas.drawingml.x2006.chart.CTDLbls;
import org.openxmlformats.schemas.drawingml.x2006.chart.CTOverlap;
import org.openxmlformats.schemas.drawingml.x2006.chart.CTPieChart;
import org.openxmlformats.schemas.drawingml.x2006.chart.CTPieSer;
import org.openxmlformats.schemas.drawingml.x2006.chart.STDLblPos;
import org.openxmlformats.schemas.drawingml.x2006.chart.STTickMark;
import org.openxmlformats.schemas.drawingml.x2006.main.CTShapeProperties;
import org.openxmlformats.schemas.drawingml.x2006.main.CTSolidColorFillProperties;
import org.openxmlformats.schemas.drawingml.x2006.main.CTTextBody;
import org.openxmlformats.schemas.drawingml.x2006.main.CTTextCharacterProperties;
import org.openxmlformats.schemas.drawingml.x2006.main.CTTextParagraph;
import org.openxmlformats.schemas.drawingml.x2006.main.CTTextParagraphProperties;

import java.util.List;

/**
 * 报告里的分布图：Word 原生图表（由 Word / WPS 自己渲染，矢量、可改、不依赖服务器字体）。
 *
 * <p>用的是项目自带的 POI 精简 schema 包，有三处与完整版不同，写法上已经规避：
 * 颜色写成标准的 srgbClr 而非线性 scrgbClr（后者在部分软件里渲染得极暗）；
 * 条形图的重叠度是该包缺失的联合类型，改为注入原始 XML；环形图的序列类缺失，所以分布占比用饼图。</p>
 */
final class ReportCharts {

    private static final String CHART_NAMESPACE = "http://schemas.openxmlformats.org/drawingml/2006/chart";
    private static final String TEXT_COLOR = "172033";
    private static final String LABEL_COLOR = "FFFFFF";
    private static final String AXIS_LINE_COLOR = "D9DEE7";
    private static final String CHART_FONT = "微软雅黑";
    private ReportCharts() {
    }

    /** 饼图的一个扇区。 */
    static final class Slice {
        final String label;
        final long value;
        final String color;

        Slice(String label, long value, String color) {
            this.label = label;
            this.value = value;
            this.color = color;
        }
    }

    /** 条形图的一个序列（一种危害等级），values 与类别一一对应。 */
    static final class Series {
        final String name;
        final String color;
        final long[] values;

        Series(String name, String color, long[] values) {
            this.name = name;
            this.color = color;
            this.values = values;
        }
    }

    /** 分布占比饼图：标签显示数量与占比，图例在右侧。 */
    static void pie(XWPFDocument doc, XWPFRun run, int widthEmu, int heightEmu, String title, List<Slice> slices)
            throws java.io.IOException, org.apache.xmlbeans.XmlException,
            org.apache.poi.openxml4j.exceptions.InvalidFormatException {
        XWPFChart chart = doc.createChart(run, widthEmu, heightEmu);
        chart.setTitleText(title);
        styleTitle(chart.getTitle());
        XDDFChartData data = chart.createData(ChartTypes.PIE, null, null);
        String[] labels = new String[slices.size()];
        Double[] values = new Double[slices.size()];
        for (int i = 0; i < slices.size(); i++) {
            labels[i] = slices.get(i).label;
            values[i] = (double) slices.get(i).value;
        }
        XDDFChartData.Series series = data.addSeries(
                XDDFDataSourcesFactory.fromArray(labels), XDDFDataSourcesFactory.fromArray(values));
        series.setTitle(title);
        for (int i = 0; i < slices.size(); i++) {
            series.getDataPoint(i).setFillProperties(fill(slices.get(i).color));
        }
        chart.plot(data);

        XDDFChartLegend legend = chart.getOrAddLegend();
        legend.setPosition(LegendPosition.RIGHT);
        legend.setOverlay(false);
        styleText(legend.getTextBody(), 9.0, false, TEXT_COLOR);

        CTPieChart pieChart = chart.getCTChart().getPlotArea().getPieChartList().get(0);
        CTPieSer pieSeries = pieChart.getSerList().get(0);
        CTDLbls labelsXml = pieSeries.addNewDLbls();
        labelsXml.addNewShowLegendKey().setVal(false);
        labelsXml.addNewShowVal().setVal(true);
        labelsXml.addNewShowCatName().setVal(false);
        labelsXml.addNewShowSerName().setVal(false);
        labelsXml.addNewShowPercent().setVal(true);
        labelsXml.addNewShowBubbleSize().setVal(false);
        // 标签放在扇区外侧：占比小的扇区放不下白字，外侧标签配引线在任何占比下都清楚
        labelsXml.addNewDLblPos().setVal(STDLblPos.OUT_END);
        labelsXml.addNewNumFmt().setFormatCode("0");
        labelsXml.addNewTxPr().set(textProperties(9.0, false, TEXT_COLOR));
        labelsXml.addNewShowLeaderLines().setVal(true);
        labelsXml.addNewLeaderLines();
        insertLabelSeparator(labelsXml);

        plainChartArea(chart);
    }

    /**
     * 横向堆叠条形图：每个类别一根条，按序列（危害等级）堆叠；数量最大的类别排在最上面。
     * categories 按数量从大到小传入，series 按堆叠顺序（从左到右）传入。
     */
    static void stackedBar(XWPFDocument doc, XWPFRun run, int widthEmu, String title,
                           List<String> categories, List<Series> series)
            throws java.io.IOException, org.apache.xmlbeans.XmlException,
            org.apache.poi.openxml4j.exceptions.InvalidFormatException {
        int heightEmu = heightFor(categories.size());
        XWPFChart chart = doc.createChart(run, widthEmu, heightEmu);
        chart.setTitleText(title);
        styleTitle(chart.getTitle());

        XDDFCategoryAxis categoryAxis = chart.createCategoryAxis(AxisPosition.LEFT);
        XDDFValueAxis valueAxis = chart.createValueAxis(AxisPosition.BOTTOM);
        categoryAxis.crossAxis(valueAxis);
        valueAxis.crossAxis(categoryAxis);
        categoryAxis.getOrAddTextProperties().setFontSize(9.0);
        categoryAxis.getOrAddShapeProperties().setLineProperties(new XDDFLineProperties(fill(AXIS_LINE_COLOR)));
        // 刻度线只是噪声：类别名已经对齐每一根条
        CTCatAx categoryAxisXml = chart.getCTChart().getPlotArea().getCatAxList().get(0);
        categoryAxisXml.addNewMajorTickMark().setVal(STTickMark.NONE);
        categoryAxisXml.addNewMinorTickMark().setVal(STTickMark.NONE);
        // 数值直接标在色块上，数值轴与网格线只会增加噪声
        valueAxis.setVisible(false);
        valueAxis.setMinimum(0);
        valueAxis.getOrAddMajorGridProperties().setFillProperties(new XDDFNoFillProperties());

        XDDFBarChartData data = (XDDFBarChartData) chart.createData(ChartTypes.BAR, categoryAxis, valueAxis);
        data.setBarDirection(BarDirection.BAR);
        data.setBarGrouping(BarGrouping.STACKED);
        // 条间距按条宽的 45%：类别多时每行只有十七八磅，条要尽量厚，色块里的数字才放得下
        data.setGapWidth(45);

        // Word 把第一个类别画在最下面，所以把传入顺序倒过来，数量最大的才在最上面
        int count = categories.size();
        String[] labels = new String[count];
        for (int i = 0; i < count; i++) {
            labels[i] = categories.get(count - 1 - i);
        }
        XDDFChartData.Series[] created = new XDDFChartData.Series[series.size()];
        for (int s = 0; s < series.size(); s++) {
            Series source = series.get(s);
            Double[] values = new Double[count];
            long any = 0;
            for (int i = 0; i < count; i++) {
                values[i] = (double) source.values[count - 1 - i];
                any += source.values[i];
            }
            if (any == 0) {
                continue; // 这档等级在展示的类别里没有漏洞，不出序列
            }
            XDDFChartData.Series createdSeries = data.addSeries(
                    XDDFDataSourcesFactory.fromArray(labels), XDDFDataSourcesFactory.fromArray(values));
            createdSeries.setTitle(source.name);
            createdSeries.setFillProperties(fill(source.color));
            created[s] = createdSeries;
        }
        chart.plot(data);

        XDDFChartLegend legend = chart.getOrAddLegend();
        legend.setPosition(LegendPosition.TOP);
        legend.setOverlay(false);
        styleText(legend.getTextBody(), 9.0, false, TEXT_COLOR);

        CTBarChart barChart = chart.getCTChart().getPlotArea().getBarChartList().get(0);
        for (CTBarSer barSeries : barChart.getSerList()) {
            CTDLbls labelsXml = barSeries.addNewDLbls();
            labelsXml.addNewShowLegendKey().setVal(false);
            labelsXml.addNewShowVal().setVal(true);
            labelsXml.addNewShowCatName().setVal(false);
            labelsXml.addNewShowSerName().setVal(false);
            labelsXml.addNewShowPercent().setVal(false);
            labelsXml.addNewShowBubbleSize().setVal(false);
            labelsXml.addNewDLblPos().setVal(STDLblPos.CTR);
            // 数字格式的第三段对应零值，留空即不显示 0
            labelsXml.addNewNumFmt().setFormatCode("0;-0;;");
            labelsXml.addNewTxPr().set(textProperties(8.0, false, LABEL_COLOR));
        }
        // 堆叠条必须完全重叠才连成整条；精简 schema 包缺这个联合类型，只能注入原始 XML
        barChart.setOverlap(CTOverlap.Factory.parse(
                "<c:overlap xmlns:c=\"" + CHART_NAMESPACE + "\" val=\"100\"/>"));

        plainChartArea(chart);
    }

    /** 条形图里所有类别行加起来的高度（磅）：类别多时每行变细，图的总高度基本不变。 */
    private static final int BAR_ROWS_POINTS = 185;
    /** 单个类别行的高度上限（磅）：类别很少时条不至于过粗。 */
    private static final int BAR_ROW_MAX_POINTS = 28;

    /**
     * 条形图高度（EMU）：标题与图例占一截，类别行合计不超过 {@link #BAR_ROWS_POINTS}。
     * 图后面还跟着明细表和口径说明，总高度不随类型数变化，概述才能稳定排在两页之内。
     */
    static int heightFor(int categories) {
        int rows = Math.min(BAR_ROW_MAX_POINTS * Math.max(1, categories), BAR_ROWS_POINTS);
        return (46 + rows) * 12700;
    }

    /**
     * 图表区域透明且不描边：报告页面已经是白底，图表自带的外框只会显得像贴上去的截图。
     * POI 的 getOrAddShapeProperties() 改的是绘图区（饼图本身那一块），管不到图表区的外框，
     * 所以这里直接改图表容器上的形状属性。
     */
    /**
     * 数据标签里「数量」与「占比」之间换行。分隔符是 xsd:string 子元素，精简 schema 包没有暴露它，
     * 用游标直接插入；换行是 DrawingML 约定的分隔符取值。
     */
    private static void insertLabelSeparator(CTDLbls labelsXml) throws org.apache.xmlbeans.XmlException {
        org.apache.xmlbeans.XmlCursor cursor = labelsXml.newCursor();
        try {
            cursor.toEndToken();
            cursor.beginElement(new javax.xml.namespace.QName(CHART_NAMESPACE, "separator"));
            cursor.insertChars("\n");
        } finally {
            cursor.dispose();
        }
    }

    private static void plainChartArea(XWPFChart chart) {
        CTChartSpace chartSpace = chart.getCTChartSpace();
        CTShapeProperties area = chartSpace.getSpPr() == null ? chartSpace.addNewSpPr() : chartSpace.getSpPr();
        area.addNewNoFill();
        area.addNewLn().addNewNoFill();
    }

    // ------------------------------------------------------------------
    // 样式
    // ------------------------------------------------------------------

    /** 图表标题：加粗深色、带中文字体。 */
    private static void styleTitle(XDDFTitle title) {
        if (title != null) {
            applyTextStyle(title.getBody() == null ? null : title.getBody().getXmlObject(), 11.0, true, TEXT_COLOR);
        }
    }

    /** 图例文字。 */
    private static void styleText(org.apache.poi.xddf.usermodel.text.XDDFTextBody body, double size,
                                  boolean bold, String color) {
        applyTextStyle(body == null ? null : body.getXmlObject(), size, bold, color);
    }

    /**
     * 给图表里的一段或多段文字设置字符样式：段落默认样式与每个文字串自身的样式都设，
     * 文字串上已有的属性（如语言）优先级更高，不覆盖掉字号和颜色。
     */
    private static void applyTextStyle(CTTextBody body, double size, boolean bold, String color) {
        if (body == null || body.getPList() == null) {
            return;
        }
        for (CTTextParagraph paragraph : body.getPList()) {
            CTTextParagraphProperties paragraphProperties = paragraph.getPPr() == null
                    ? paragraph.addNewPPr() : paragraph.getPPr();
            paragraphProperties.setDefRPr(characterProperties(size, bold, color));
            if (paragraph.getRList() != null) {
                for (org.openxmlformats.schemas.drawingml.x2006.main.CTRegularTextRun run : paragraph.getRList()) {
                    run.setRPr(characterProperties(size, bold, color));
                }
            }
        }
    }

    /** 数据标签的文字样式。 */
    private static CTTextBody textProperties(double size, boolean bold, String color) {
        CTTextBody body = CTTextBody.Factory.newInstance();
        CTTextParagraph paragraph = body.addNewP();
        paragraph.addNewPPr().setDefRPr(characterProperties(size, bold, color));
        return body;
    }

    private static CTTextCharacterProperties characterProperties(double size, boolean bold, String color) {
        CTTextCharacterProperties properties = CTTextCharacterProperties.Factory.newInstance();
        properties.setSz((int) Math.round(size * 100));
        properties.setB(bold);
        properties.addNewSolidFill().addNewSrgbClr().setVal(bytes(color));
        properties.addNewLatin().setTypeface(CHART_FONT);
        properties.addNewEa().setTypeface(CHART_FONT);
        return properties;
    }

    private static XDDFSolidFillProperties fill(String hex) {
        CTSolidColorFillProperties solidFill = CTSolidColorFillProperties.Factory.newInstance();
        solidFill.addNewSrgbClr().setVal(bytes(hex));
        return new XDDFSolidFillProperties(solidFill);
    }

    private static byte[] bytes(String hex) {
        return new byte[]{(byte) Integer.parseInt(hex.substring(0, 2), 16),
                (byte) Integer.parseInt(hex.substring(2, 4), 16),
                (byte) Integer.parseInt(hex.substring(4, 6), 16)};
    }
}
