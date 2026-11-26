package com.codeaudit.code_audit_backend.export.report;

import lombok.Value;

/**
 * 项目代码规模：源文件数、总行数、非空行。
 *
 * <p>行数是物理行（以换行符切分），总行数含空行与注释；非空行是至少含一个非空白字符的行。
 * 平台不在扫描时记录代码规模，本值由 {@link ProjectCodeStatsService} 在导出时从项目代码包现算。</p>
 */
@Value
public class ProjectCodeStats {

    /** 归档可用且已完成统计。 */
    boolean available;
    /** 不可用原因（available=false 时有值）。 */
    String reason;
    long sourceFiles;
    long totalLines;
    long nonBlankLines;
    /** 源文件字节数（解压后）。 */
    long sourceBytes;
    /** 触及读取上限，统计结果不完整。 */
    boolean truncated;

    static ProjectCodeStats unavailable(String reason) {
        return new ProjectCodeStats(false, reason, 0, 0, 0, 0, false);
    }

    /** 封面一行文案：{@code 源文件 1,234 个 · 56,789 行}；不可用时给原因。 */
    public String scaleText() {
        if (!available) {
            return "—（" + reason + "）";
        }
        if (sourceFiles == 0) {
            return "未发现源码文件";
        }
        return "源文件 " + formatted(sourceFiles) + " 个 · " + formatted(totalLines) + " 行";
    }

    /** 概况表里的明细：{@code 源文件 1,234 个，共 56,789 行（非空 48,210 行）}。 */
    public String detailText() {
        if (!available || sourceFiles == 0) {
            return scaleText();
        }
        String text = "源文件 " + formatted(sourceFiles) + " 个，共 " + formatted(totalLines)
                + " 行，其中非空 " + formatted(nonBlankLines) + " 行";
        return truncated ? text + "（超出读取上限，结果不完整）" : text;
    }

    private static String formatted(long value) {
        return String.format(java.util.Locale.ROOT, "%,d", value);
    }
}
