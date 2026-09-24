package com.audit.service;

import com.audit.model.OwaspTop10;
import com.audit.model.Report;
import com.audit.model.Vulnerability;
import com.audit.repository.OwaspTop10Repository;
import com.audit.repository.ReportRepository;
import com.audit.repository.VulnerabilityRepository;
import com.audit.util.ImageUtils;
import org.apache.poi.wp.usermodel.HeaderFooterType;
import org.apache.poi.xwpf.usermodel.*;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTBody;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTDocument1;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTP;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTPPr;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTR;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTRow;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTText;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.STFldCharType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Optional;
import java.util.function.BiFunction;

@Service
public class ReportService {
    private static final Logger logger = LoggerFactory.getLogger(ReportService.class);

    private static final java.util.regex.Pattern MARKDOWN_IMAGE_PATTERN = java.util.regex.Pattern
            .compile("!\\[([^\\]]*)\\]\\(([^)]*)\\)");

    private static final String RETEST_MARKER = "【漏洞复测】";
    private static final ThreadLocal<Boolean> exportIsRetest = ThreadLocal.withInitial(() -> false);

    @Autowired
    private ReportRepository reportRepository;

    @Autowired
    private VulnerabilityRepository vulnerabilityRepository;

    @Autowired
    private OwaspTop10Repository owaspTop10Repository;

    @org.springframework.beans.factory.annotation.Value("${upload.folder}")
    private String uploadFolder;

    public List<Report> getAllReports() {
        return reportRepository.findAll();
    }

    public Optional<Report> getReportById(Long id) {
        return reportRepository.findById(id);
    }

    public Report createReport(Report report) {
        return reportRepository.save(report);
    }

    public Report updateReport(Long id, Report updatedReport) {
        Optional<Report> existingReport = reportRepository.findById(id);
        if (existingReport.isPresent()) {
            Report report = existingReport.get();
            report.setName(updatedReport.getName());
            report.setDescription(updatedReport.getDescription());
            report.setStatus(updatedReport.getStatus());
            report.setSeverity(updatedReport.getSeverity());
            report.setCreatedAt(updatedReport.getCreatedAt());
            report.setUpdatedAt(updatedReport.getUpdatedAt());
            return reportRepository.save(report);
        }
        return null;
    }

    public void deleteReport(Long id) {
        reportRepository.deleteById(id);
    }

    public List<Report> getReportsByStatus(String status) {
        return reportRepository.findByStatus(status);
    }

    public List<Report> getReportsBySeverity(String severity) {
        return reportRepository.findBySeverity(severity);
    }

    public Optional<Report> getReportByName(String name) {
        return reportRepository.findByName(name);
    }

    /**
     * Export bank-formal vulnerability report using DOCX template.
     */
    public byte[] exportReport(String systemName, String systemVersion, String discoveryType, boolean isRetest)
            throws IOException, ParseException {
        logger.info("Exporting report for systemName: {}, systemVersion: {}, discoveryType: {}, isRetest: {}",
                systemName, systemVersion, discoveryType, isRetest);

        List<Vulnerability> vulnerabilities = loadVulnerabilities(systemName, systemVersion, discoveryType,
                isRetest);
        return renderReport(systemName, systemVersion, discoveryType, isRetest, vulnerabilities);
    }

    /**
     * Export a report containing exactly one vulnerability using the standard report template.
     */
    public byte[] exportVulnerabilityReport(Vulnerability vulnerability, boolean isRetest)
            throws IOException, ParseException {
        List<Vulnerability> vulnerabilities = new ArrayList<>();
        if (VulnerabilityService.isEffectiveVulnerability(vulnerability)) {
            vulnerabilities.add(vulnerability);
        }
        return renderReport(
                vulnerability.getSystemName(),
                vulnerability.getSystemVersion(),
                vulnerability.getDiscoveryType(),
                isRetest,
                vulnerabilities);
    }

    private byte[] renderReport(
            String systemName,
            String systemVersion,
            String discoveryType,
            boolean isRetest,
            List<Vulnerability> vulnerabilities) throws IOException, ParseException {
        logger.info("Rendering report with {} vulnerabilities, isRetest: {}", vulnerabilities.size(), isRetest);

        System.setProperty("upload.folder", this.uploadFolder);

        Resource resource = new ClassPathResource("templates/模版.docx");
        InputStream templateInputStream = resource.getInputStream();
        XWPFDocument document = new XWPFDocument(templateInputStream);
        exportIsRetest.set(isRetest);

        try {
            logger.info("Found {} vulnerabilities for export", vulnerabilities.size());

            SeverityStats stats = countSeverities(vulnerabilities);
            String[] timeValues = resolveTimeRange(vulnerabilities);
            String reportTitle = buildReportTitle(discoveryType, isRetest);
            String reportNo = buildReportNo(systemName, systemVersion, discoveryType, isRetest);
            String processLabel = isRetest ? "复测过程" : "测试过程";
            String conclusion = buildConclusion(discoveryType, isRetest, stats);
            String recommendation = buildRecommendation(stats);
            String toolsSection = buildToolsSection(discoveryType);
            String vulnSummary = buildVulnSummary(stats, isRetest);
            String riskLevel = buildRiskLevel(stats);
            String riskSummary = buildRiskSummary(discoveryType, isRetest, stats);
            String remediationTimeline = buildRemediationTimeline(stats);
            String keyFindingSummary = buildKeyFindingSummary(vulnerabilities);

            BiFunction<XWPFRun, String, String> globalReplace = (run, runText) -> {
                if (runText == null) {
                    return null;
                }
                String text = runText;
                text = text.replace("${projectName}", nullToEmpty(systemName));
                text = text.replace("${systemVersion}", nullToEmpty(systemVersion));
                text = text.replace("${discoveryType}", nullToEmpty(discoveryType));
                text = text.replace("${reportTitle}", reportTitle);
                text = text.replace("${reportNo}", reportNo);
                text = text.replace("${formatVersion}", "V2.0");
                text = text.replace("${startTime}", timeValues[0]);
                text = text.replace("${endTime}", timeValues[1]);
                text = text.replace("${time}", timeValues[2]);
                text = text.replace("${Conclusion}", conclusion);
                text = text.replace("${recommendation}", recommendation);
                text = text.replace("${toolsSection}", toolsSection);
                text = text.replace("${vulnSummary}", vulnSummary);
                text = text.replace("${riskLevel}", riskLevel);
                text = text.replace("${riskSummary}", riskSummary);
                text = text.replace("${remediationTimeline}", remediationTimeline);
                text = text.replace("${keyFindingSummary}", keyFindingSummary);
                text = text.replace("${criticalCount}", String.valueOf(stats.critical));
                text = text.replace("${highCount}", String.valueOf(stats.high));
                text = text.replace("${mediumCount}", String.valueOf(stats.medium));
                text = text.replace("${lowCount}", String.valueOf(stats.low));
                text = text.replace("${totalCount}", String.valueOf(stats.total));
                text = text.replace("${processLabel}", processLabel);
                // Legacy tool placeholders kept for compatibility
                ToolInfo primary = primaryTool(discoveryType);
                text = text.replace("${toolName}", primary.name);
                text = text.replace("${toolFunc}", primary.func);
                text = text.replace("${toolAddr}", primary.addr);
                return text;
            };

            applyGlobalReplacements(document, globalReplace);

            if (vulnerabilities.isEmpty()) {
                clearFirstVulnBlock(document);
            } else {
                Vulnerability first = vulnerabilities.get(0);
                insertFirstVulnerabilitySubsystem(document, first);
                BiFunction<XWPFRun, String, String> firstReplace = createVulnerabilityReplaceFunction(first, 1);
                for (XWPFParagraph paragraph : document.getParagraphs()) {
                    replaceVariablesInParagraph(paragraph, firstReplace);
                }
                for (XWPFTable table : document.getTables()) {
                    replaceVariablesInTable(table, firstReplace);
                }
                insertAdditionalVulnerabilitiesAtMarker(document, vulnerabilities, processLabel);
            }

            processTableOfContents(document);
            addPageNumbers(document);

            ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
            document.write(outputStream);
            document.close();
            templateInputStream.close();

            return updateTocWithSpire(outputStream.toByteArray());
        } finally {
            exportIsRetest.remove();
        }
    }

    /**
     * Build the vulnerability import DOCX from the same source template used for report export.
     */
    public byte[] buildVulnerabilityImportTemplate() throws IOException {
        Resource resource = new ClassPathResource("templates/模版.docx");
        try (InputStream templateInputStream = resource.getInputStream();
                XWPFDocument document = new XWPFDocument(templateInputStream);
                ByteArrayOutputStream outputStream = new ByteArrayOutputStream()) {
            String systemName = "核心交易系统";
            String systemVersion = "v1.0.0";
            String discoveryType = "代码审计";
            String discoveryDate = new SimpleDateFormat("yyyy年MM月dd日").format(new Date());

            Vulnerability first = buildImportTemplateVulnerability(
                    "填写漏洞名称", "", "中危", "填写漏洞类型", discoveryDate,
                    "（在此填写问题描述）",
                    "（在此填写测试过程）",
                    "（在此填写修复建议）");
            Vulnerability second = buildImportTemplateVulnerability(
                    "填写漏洞名称", "", "中危", "填写漏洞类型", discoveryDate,
                    "（在此填写问题描述）",
                    "（在此填写测试过程）",
                    "（在此填写修复建议）");
            List<Vulnerability> vulnerabilities = new ArrayList<>();
            vulnerabilities.add(first);
            vulnerabilities.add(second);

            SeverityStats stats = countSeverities(vulnerabilities);
            String reportTitle = buildReportTitle(discoveryType, false);
            String reportNo = "SEC-IMPORT-TEMPLATE";
            String[] timeValues = { discoveryDate, discoveryDate, discoveryDate };

            BiFunction<XWPFRun, String, String> globalReplace = (run, runText) -> {
                if (runText == null) {
                    return null;
                }
                String text = runText;
                text = text.replace("${projectName}", systemName);
                text = text.replace("${systemVersion}", systemVersion);
                text = text.replace("${discoveryType}", discoveryType);
                text = text.replace("${reportTitle}", reportTitle);
                text = text.replace("${reportNo}", reportNo);
                text = text.replace("${formatVersion}", "V2.0");
                text = text.replace("${startTime}", timeValues[0]);
                text = text.replace("${endTime}", timeValues[1]);
                text = text.replace("${time}", timeValues[2]);
                text = text.replace("${Conclusion}", "请按正式漏洞报告格式填写本模板中的系统信息和问题详述。");
                text = text.replace("${recommendation}", "填写完成后可直接通过漏洞批量导入功能上传。");
                text = text.replace("${toolsSection}", "按实际测试工具填写。");
                text = text.replace("${vulnSummary}", "请填写本次发现的漏洞明细。");
                text = text.replace("${riskLevel}", "待确认");
                text = text.replace("${riskSummary}", "风险等级以问题详述中填写的危害等级为准。");
                text = text.replace("${remediationTimeline}", "请结合实际风险确定整改计划。");
                text = text.replace("${keyFindingSummary}", "请填写关键漏洞信息。");
                text = text.replace("${criticalCount}", "0");
                text = text.replace("${highCount}", "0");
                text = text.replace("${mediumCount}", String.valueOf(stats.medium));
                text = text.replace("${lowCount}", "0");
                text = text.replace("${totalCount}", String.valueOf(stats.total));
                text = text.replace("${processLabel}", "测试过程");
                ToolInfo primary = primaryTool(discoveryType);
                text = text.replace("${toolName}", primary.name);
                text = text.replace("${toolFunc}", primary.func);
                text = text.replace("${toolAddr}", primary.addr);
                return text;
            };

            applyGlobalReplacements(document, globalReplace);
            insertFirstVulnerabilitySubsystem(document, first);
            BiFunction<XWPFRun, String, String> firstReplace = createVulnerabilityReplaceFunction(first, 1);
            for (XWPFParagraph paragraph : document.getParagraphs()) {
                replaceVariablesInParagraph(paragraph, firstReplace);
            }
            for (XWPFTable table : document.getTables()) {
                replaceVariablesInTable(table, firstReplace);
            }
            insertAdditionalVulnerabilitiesAtMarker(document, vulnerabilities, "测试过程");
            processTableOfContents(document);
            addPageNumbers(document);
            document.write(outputStream);
            return outputStream.toByteArray();
        }
    }

    private Vulnerability buildImportTemplateVulnerability(
            String name,
            String vulnNo,
            String severity,
            String type,
            String discoveryDate,
            String description,
            String process,
            String fixSuggestion) {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setName(name);
        vulnerability.setVulnNo(vulnNo);
        vulnerability.setSeverity(severity);
        vulnerability.setType(type);
        vulnerability.setDiscoveryDate(discoveryDate);
        vulnerability.setCurrent_Vuln_Description(description);
        vulnerability.setVulContent(process);
        vulnerability.setCurrent_Fix_Suggestion(fixSuggestion);
        return vulnerability;
    }

    private List<Vulnerability> loadVulnerabilities(String systemName, String systemVersion, String discoveryType,
            boolean isRetest) {
        List<Vulnerability> vulnerabilities;
        if (discoveryType != null && !discoveryType.isEmpty()) {
            vulnerabilities = vulnerabilityRepository.findRealBySystemNameAndSystemVersionAndDiscoveryType(systemName,
                    systemVersion, discoveryType);
        } else {
            vulnerabilities = vulnerabilityRepository.findRealBySystemNameAndSystemVersion(systemName, systemVersion);
        }
        if (!isRetest) {
            return vulnerabilities;
        }
        List<Vulnerability> retested = new ArrayList<>();
        for (Vulnerability vuln : vulnerabilities) {
            if (hasRetestData(vuln)) {
                retested.add(vuln);
            }
        }
        return retested;
    }

    private static class SeverityStats {
        int critical;
        int high;
        int medium;
        int low;
        int total;
    }

    private SeverityStats countSeverities(List<Vulnerability> vulnerabilities) {
        SeverityStats stats = new SeverityStats();
        stats.total = vulnerabilities.size();
        for (Vulnerability vuln : vulnerabilities) {
            String bucket = severityBucket(vuln.getSeverity());
            switch (bucket) {
                case "严重":
                    stats.critical++;
                    break;
                case "高危":
                    stats.high++;
                    break;
                case "中危":
                    stats.medium++;
                    break;
                case "低危":
                    stats.low++;
                    break;
                default:
                    break;
            }
        }
        return stats;
    }

    /**
     * Normalize severity into 严重/高危/中危/低危 or empty when unknown.
     */
    private String severityBucket(String severity) {
        if (!StringUtils.hasText(severity)) {
            return "";
        }
        String s = severity.trim();
        String upper = s.toUpperCase();
        if ("严重".equals(s) || "CRITICAL".equals(upper)) {
            return "严重";
        }
        if ("高危".equals(s) || "高".equals(s) || "HIGH".equals(upper)) {
            return "高危";
        }
        if ("中危".equals(s) || "中".equals(s) || "MEDIUM".equals(upper)) {
            return "中危";
        }
        if ("低危".equals(s) || "低".equals(s) || "LOW".equals(upper)) {
            return "低危";
        }
        return "";
    }

    private String convertSeverityToChinese(String severity) {
        if (severity == null) {
            return "";
        }
        String bucket = severityBucket(severity);
        return StringUtils.hasText(bucket) ? bucket : severity.trim();
    }

    private String[] resolveTimeRange(List<Vulnerability> vulnerabilities) {
        String[] timeValues = { "", "", "" };
        if (vulnerabilities.isEmpty()) {
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd");
            String today = sdf.format(new Date());
            timeValues[0] = today;
            timeValues[1] = today;
            timeValues[2] = formatDateToChineseYearMonth(new Date());
            return timeValues;
        }

        String earliest = vulnerabilities.get(0).getDiscoveryDate();
        String latest = vulnerabilities.get(0).getDiscoveryDate();
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd");

        for (Vulnerability vuln : vulnerabilities) {
            String d = vuln.getDiscoveryDate();
            if (!StringUtils.hasText(d)) {
                continue;
            }
            try {
                Date current = sdf.parse(normalizeDateString(d));
                if (!StringUtils.hasText(earliest) || current.before(sdf.parse(normalizeDateString(earliest)))) {
                    earliest = d;
                }
                if (!StringUtils.hasText(latest) || current.after(sdf.parse(normalizeDateString(latest)))) {
                    latest = d;
                }
            } catch (Exception ignored) {
                // keep original string comparison fallback
                if (!StringUtils.hasText(earliest) || d.compareTo(earliest) < 0) {
                    earliest = d;
                }
                if (!StringUtils.hasText(latest) || d.compareTo(latest) > 0) {
                    latest = d;
                }
            }
        }

        timeValues[0] = nullToEmpty(earliest);
        timeValues[1] = nullToEmpty(latest);
        try {
            timeValues[2] = formatDateToChineseYearMonth(sdf.parse(normalizeDateString(latest)));
        } catch (Exception e) {
            timeValues[2] = nullToEmpty(latest);
        }
        return timeValues;
    }

    private String normalizeDateString(String date) {
        if (date == null) {
            return "";
        }
        // Support "yyyy年MM月dd日"
        String normalized = date.trim()
                .replace("年", "-")
                .replace("月", "-")
                .replace("日", "");
        if (normalized.matches("\\d{4}-\\d{1,2}-\\d{1,2}")) {
            String[] parts = normalized.split("-");
            return String.format("%s-%02d-%02d", parts[0], Integer.parseInt(parts[1]), Integer.parseInt(parts[2]));
        }
        return date.trim();
    }

    private String buildReportTitle(String discoveryType, boolean isRetest) {
        String type = StringUtils.hasText(discoveryType) ? discoveryType : "安全测试";
        return isRetest ? type + "复测报告" : type + "报告";
    }

    private String buildReportNo(String systemName, String systemVersion, String discoveryType, boolean isRetest) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyyMMdd");
        String date = sdf.format(new Date());
        String type = isRetest ? "RT" : "AT";
        return "SEC-" + type + "-" + date + "-"
                + normalizeReportNoPart(systemName) + "-"
                + normalizeReportNoPart(systemVersion) + "-"
                + normalizeReportNoPart(discoveryType);
    }

    private String normalizeReportNoPart(String value) {
        if (!StringUtils.hasText(value)) {
            return "NA";
        }
        String normalized = value.trim()
                .replaceAll("[^0-9A-Za-z\\p{IsHan}]+", "-")
                .replaceAll("^-+|-+$", "");
        if (!StringUtils.hasText(normalized)) {
            return "NA";
        }
        return normalized.length() > 24 ? normalized.substring(0, 24) : normalized;
    }

    private String buildConclusion(String discoveryType, boolean isRetest, SeverityStats stats) {
        String type = StringUtils.hasText(discoveryType) ? discoveryType : "安全测试";
        if (stats.total == 0) {
            return isRetest
                    ? "通过" + type + "复测，相关漏洞均已复核，当前版本未发现仍需报告的安全问题。"
                    : "通过" + type + "，系统版本未发现新增安全漏洞。";
        }
        String summary = buildCountPhrase(stats);
        if (isRetest) {
            return "通过" + type + "复测，共复核 " + stats.total + " 个漏洞（" + summary + "），详情见问题详述。";
        }
        return "通过" + type + "，发现系统存在 " + stats.total + " 个安全漏洞，分别为" + summary + "。";
    }

    private String buildVulnSummary(SeverityStats stats, boolean isRetest) {
        if (stats.total == 0) {
            return isRetest ? "本次复测范围内无可报告漏洞。" : "本次测试未发现新增安全漏洞。";
        }
        return "共 " + stats.total + " 个漏洞，其中" + buildCountPhrase(stats) + "。统计口径与附录 A 风险等级定义一致。";
    }

    private String buildRiskLevel(SeverityStats stats) {
        if (stats.total == 0) {
            return "未发现可报告风险";
        }
        if (stats.critical > 0) {
            return "严重";
        }
        if (stats.high > 0) {
            return "高危";
        }
        if (stats.medium > 0) {
            return "中危";
        }
        if (stats.low > 0) {
            return "低危";
        }
        return "待确认";
    }

    private String buildRiskSummary(String discoveryType, boolean isRetest, SeverityStats stats) {
        String type = StringUtils.hasText(discoveryType) ? discoveryType : "安全测试";
        if (stats.total == 0) {
            return isRetest
                    ? "本次" + type + "复测未发现仍需报告的安全风险，建议继续保持上线前复核与持续监控。"
                    : "本次" + type + "未发现可报告安全风险，建议持续执行安全基线检查与版本变更复核。";
        }
        return "本次" + (isRetest ? type + "复测" : type)
                + "共覆盖 " + stats.total + " 个可报告问题，整体风险评级为「"
                + buildRiskLevel(stats) + "」。其中" + buildCountPhrase(stats)
                + "，应结合业务暴露面、资产重要性和修复窗口确定整改优先级。";
    }

    private String buildRemediationTimeline(SeverityStats stats) {
        if (stats.total == 0) {
            return "未发现需纳入本报告闭环的问题。建议按月复核安全基线，并在版本发布前执行安全测试。";
        }
        if (stats.critical > 0) {
            return "严重问题建议立即处置并完成临时风险缓释；高危问题建议 3 个工作日内完成修复；中低危问题纳入版本整改计划，修复后统一提交复测。";
        }
        if (stats.high > 0) {
            return "高危问题建议 3 个工作日内完成修复并提交复测；中危问题建议 7 个工作日内完成修复；低危问题纳入常规迭代处理。";
        }
        if (stats.medium > 0) {
            return "中危问题建议 7 个工作日内完成修复并提交复测；低危问题纳入常规迭代处理。";
        }
        return "低危问题建议纳入后续版本计划修复，并在变更上线前完成回归验证。";
    }

    private String buildKeyFindingSummary(List<Vulnerability> vulnerabilities) {
        if (vulnerabilities == null || vulnerabilities.isEmpty()) {
            return "未发现需列入报告的关键问题。";
        }
        List<String> findings = new ArrayList<>();
        int limit = Math.min(vulnerabilities.size(), 5);
        for (int i = 0; i < limit; i++) {
            Vulnerability vuln = vulnerabilities.get(i);
            String severity = convertSeverityToChinese(vuln.getSeverity());
            String name = StringUtils.hasText(vuln.getName()) ? vuln.getName().trim() : "未命名漏洞";
            findings.add("[" + (StringUtils.hasText(severity) ? severity : "等级待确认") + "] " + name);
        }
        String suffix = vulnerabilities.size() > limit ? " 等" + vulnerabilities.size() + "项。" : "。";
        return String.join("；", findings) + suffix;
    }

    private String buildCountPhrase(SeverityStats stats) {
        List<String> parts = new ArrayList<>();
        if (stats.critical > 0) {
            parts.add(stats.critical + " 个严重");
        }
        if (stats.high > 0) {
            parts.add(stats.high + " 个高危");
        }
        if (stats.medium > 0) {
            parts.add(stats.medium + " 个中危");
        }
        if (stats.low > 0) {
            parts.add(stats.low + " 个低危");
        }
        if (parts.isEmpty()) {
            return stats.total + " 个（等级待确认）";
        }
        return String.join("、", parts);
    }

    private String buildRecommendation(SeverityStats stats) {
        if (stats.total == 0) {
            return "建议持续落实安全开发生命周期要求，在版本变更与上线前保持代码审计/安全测试，并对第三方组件与暴露面保持定期复核。";
        }
        if (stats.critical > 0 || stats.high > 0) {
            return "存在严重或高危问题，建议立即组织整改与验证，完成修复前严格控制相关功能对外暴露；中危、低危问题纳入限期整改计划，并由安全侧复测确认关闭。";
        }
        if (stats.medium > 0) {
            return "建议按优先级限期完成中危问题整改，低危问题纳入常规修复计划，修复后提交安全侧复测关闭。";
        }
        return "建议按计划完成低危问题整改，并在后续版本中持续跟踪验证。";
    }

    private static class ToolInfo {
        final String name;
        final String func;
        final String addr;

        ToolInfo(String name, String func, String addr) {
            this.name = name;
            this.func = func;
            this.addr = addr;
        }
    }

    private ToolInfo primaryTool(String discoveryType) {
        List<ToolInfo> tools = toolsForDiscoveryType(discoveryType);
        return tools.isEmpty() ? new ToolInfo("安全检测工具", "开展安全检测与分析", "") : tools.get(0);
    }

    private List<ToolInfo> toolsForDiscoveryType(String discoveryType) {
        List<ToolInfo> tools = new ArrayList<>();
        if ("代码审计".equals(discoveryType)) {
            tools.add(new ToolInfo("IDEA", "代码审阅与静态分析辅助", "https://www.jetbrains.com/idea/"));
            tools.add(new ToolInfo("SAST 扫描引擎", "污点追踪与规则匹配检测", ""));
        } else if ("渗透测试".equals(discoveryType)) {
            tools.add(new ToolInfo("Nmap", "端口扫描、服务识别", "https://nmap.org/"));
            tools.add(new ToolInfo("Burp Suite", "HTTP 数据包拦截、修改与重放", "https://portswigger.net/"));
            tools.add(new ToolInfo("SQLMap", "SQL 注入漏洞验证", "https://sqlmap.org/"));
        } else if ("监控分析".equals(discoveryType)) {
            tools.add(new ToolInfo("安全监控平台", "日志关联分析与异常行为研判", ""));
        } else if ("SCA 组件漏洞".equals(discoveryType)) {
            tools.add(new ToolInfo("SCA 组件分析", "识别开源组件及已知漏洞", ""));
        } else {
            tools.add(new ToolInfo("安全检测工具", "开展安全检测与分析", ""));
        }
        return tools;
    }

    private String buildToolsSection(String discoveryType) {
        List<ToolInfo> tools = toolsForDiscoveryType(discoveryType);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < tools.size(); i++) {
            ToolInfo t = tools.get(i);
            sb.append(i + 1).append(". ").append(t.name).append(" — ").append(t.func);
            if (StringUtils.hasText(t.addr)) {
                sb.append("（").append(t.addr).append("）");
            }
            if (i < tools.size() - 1) {
                sb.append("\r\n");
            }
        }
        return sb.toString();
    }

    private void applyGlobalReplacements(XWPFDocument document, BiFunction<XWPFRun, String, String> globalReplace) {
        for (XWPFHeaderFooter header : document.getHeaderList()) {
            for (XWPFParagraph paragraph : header.getParagraphs()) {
                replaceGlobalVariablesInParagraph(paragraph, globalReplace);
            }
            for (XWPFTable table : header.getTables()) {
                replaceGlobalVariablesInTable(table, globalReplace);
            }
        }
        for (XWPFParagraph paragraph : document.getParagraphs()) {
            replaceGlobalVariablesInParagraph(paragraph, globalReplace);
        }
        for (XWPFTable table : document.getTables()) {
            replaceGlobalVariablesInTable(table, globalReplace);
        }
    }

    private void clearFirstVulnBlock(XWPFDocument document) {
        BiFunction<XWPFRun, String, String> clear = (run, runText) -> {
            if (runText == null) {
                return null;
            }
            String text = runText;
            text = text.replace("${vulnIndex}. ${vulnName}", "版本未发现新增安全漏洞");
            text = text.replace("${vulnIndex}", "");
            text = text.replace("${vulnName}", "版本未发现新增安全漏洞");
            text = text.replace("${vulnNo}", "-");
            text = text.replace("${vulnSeverity}", "-");
            text = text.replace("${vulnType}", "-");
            text = text.replace("${vulnDiscoveryDate}", "-");
            text = text.replace("${problemDescription}", "本次测试范围内未发现需报告的安全漏洞。");
            text = text.replace("${vulContent}", "");
            text = text.replace("${repairRemediation}", "");
            text = text.replace("${VulnRest}", "");
            return text;
        };
        for (XWPFParagraph paragraph : document.getParagraphs()) {
            replaceVariablesInParagraph(paragraph, clear);
        }
        for (XWPFTable table : document.getTables()) {
            replaceVariablesInTable(table, clear);
        }
    }

    private void insertFirstVulnerabilitySubsystem(XWPFDocument document, Vulnerability vulnerability) {
        for (XWPFTable table : document.getTables()) {
            List<XWPFTableRow> rows = table.getRows();
            for (int i = 0; i < rows.size(); i++) {
                XWPFTableRow row = rows.get(i);
                boolean discoveryDateRow = row.getTableCells().stream()
                        .anyMatch(cell -> cell.getText() != null && cell.getText().contains("${vulnDiscoveryDate}"));
                if (!discoveryDateRow) {
                    continue;
                }

                XWPFTableRow subsystemRow = new XWPFTableRow((CTRow) row.getCtRow().copy(), table);
                BiFunction<XWPFRun, String, String> replace = (run, runText) -> runText == null ? null : runText
                        .replace("发现时间", "子系统名称")
                        .replace("${vulnDiscoveryDate}", nullToEmpty(vulnerability.getSubsystemName()));
                for (XWPFTableCell cell : subsystemRow.getTableCells()) {
                    for (XWPFParagraph paragraph : cell.getParagraphs()) {
                        replaceVariablesInParagraph(paragraph, replace);
                    }
                }
                table.addRow(subsystemRow, i + 1);
                return;
            }
        }
        logger.warn("Vulnerability discovery date marker not found; subsystem metadata was not inserted");
    }

    private BiFunction<XWPFRun, String, String> createVulnerabilityReplaceFunction(Vulnerability vulnerability,
            int index) {
        String severityCN = convertSeverityToChinese(vulnerability.getSeverity());
        String problemDescription = resolveProblemDescription(vulnerability);
        String repairRemediation = resolveRepairRemediation(vulnerability);
        String vulContent = resolveExportVulContent(vulnerability);
        String vulnNo = StringUtils.hasText(vulnerability.getVulnNo())
                ? vulnerability.getVulnNo()
                : (vulnerability.getId() != null ? String.valueOf(vulnerability.getId()) : "");

        return (run, runText) -> {
            if (runText == null) {
                return null;
            }
            String text = runText;
            text = text.replace("${vulnIndex}", String.valueOf(index));
            if (vulnerability.getName() != null) {
                text = text.replace("${vulnName}", vulnerability.getName());
            }
            text = text.replace("${vulnNo}", vulnNo);
            text = text.replace("${vulnSeverity}", severityCN);
            text = text.replace("${vulnType}", nullToEmpty(vulnerability.getType()));
            text = text.replace("${vulnDiscoveryDate}", nullToEmpty(vulnerability.getDiscoveryDate()));
            text = text.replace("${problemDescription}", problemDescription);
            if (vulContent != null) {
                text = text.replace("${vulContent}", vulContent.replace("\n", "\r\n"));
            }
            text = text.replace("${repairRemediation}", repairRemediation);
            return text;
        };
    }

    private String resolveProblemDescription(Vulnerability vulnerability) {
        if (StringUtils.hasText(vulnerability.getCurrent_Vuln_Description())) {
            return vulnerability.getCurrent_Vuln_Description().trim();
        }
        if (StringUtils.hasText(vulnerability.getType())) {
            Optional<OwaspTop10> owaspOpt = owaspTop10Repository.findByName(vulnerability.getType());
            if (owaspOpt.isPresent() && StringUtils.hasText(owaspOpt.get().getDescription())) {
                return owaspOpt.get().getDescription().trim();
            }
        }
        return "暂无详细问题描述。";
    }

    private String resolveRepairRemediation(Vulnerability vulnerability) {
        if (StringUtils.hasText(vulnerability.getCurrent_Fix_Suggestion())) {
            return vulnerability.getCurrent_Fix_Suggestion().trim();
        }
        if (StringUtils.hasText(vulnerability.getType())) {
            Optional<OwaspTop10> owaspOpt = owaspTop10Repository.findByName(vulnerability.getType());
            if (owaspOpt.isPresent() && StringUtils.hasText(owaspOpt.get().getRemediation())) {
                return owaspOpt.get().getRemediation().trim();
            }
        }
        return "请结合业务场景进行加固，修复后提交安全侧复测。";
    }

    /**
     * Insert vulnerability blocks 2..N before the ${VulnRest} marker, then clear the marker.
     */
    private void insertAdditionalVulnerabilitiesAtMarker(XWPFDocument document, List<Vulnerability> vulnerabilities,
            String processLabel) {
        if (vulnerabilities.size() <= 1) {
            clearVulnRestMarker(document);
            return;
        }

        CTDocument1 ctdoc = document.getDocument();
        CTBody body = ctdoc.getBody();
        List<CTP> ctParagraphs = body.getPList();
        int markerIndex = -1;
        for (int i = 0; i < ctParagraphs.size(); i++) {
            XWPFParagraph para = new XWPFParagraph(ctParagraphs.get(i), document);
            String text = para.getText();
            if (text != null && text.contains("${VulnRest}")) {
                markerIndex = i;
                break;
            }
        }

        if (markerIndex < 0) {
            logger.warn("${VulnRest} marker not found; skipping additional vulnerability blocks");
            return;
        }

        int insertIndex = markerIndex;
        for (int i = 1; i < vulnerabilities.size(); i++) {
            Vulnerability vuln = vulnerabilities.get(i);
            int displayIndex = i + 1;
            logger.info("Inserting vulnerability block {}: {}", displayIndex, vuln.getName());

            insertIndex = insertPlainParagraph(body, insertIndex,
                    displayIndex + ". " + nullToEmpty(vuln.getName()), true, "Heading3");
            insertIndex = insertPlainParagraph(body, insertIndex,
                    "漏洞编号：" + (StringUtils.hasText(vuln.getVulnNo()) ? vuln.getVulnNo()
                            : (vuln.getId() != null ? String.valueOf(vuln.getId()) : "")),
                    false, null);
            insertIndex = insertPlainParagraph(body, insertIndex,
                    "危害等级：" + convertSeverityToChinese(vuln.getSeverity()), false, null);
            insertIndex = insertPlainParagraph(body, insertIndex,
                    "漏洞类型：" + nullToEmpty(vuln.getType()), false, null);
            insertIndex = insertPlainParagraph(body, insertIndex,
                    "发现时间：" + nullToEmpty(vuln.getDiscoveryDate()), false, null);
            insertIndex = insertPlainParagraph(body, insertIndex,
                    "子系统名称：" + nullToEmpty(vuln.getSubsystemName()), false, null);
            insertIndex = insertPlainParagraph(body, insertIndex, "问题描述", true, null);
            insertIndex = insertContentParagraph(document, body, insertIndex, resolveProblemDescription(vuln));
            insertIndex = insertPlainParagraph(body, insertIndex, processLabel, true, null);
            insertIndex = insertContentParagraph(document, body, insertIndex, resolveExportVulContent(vuln));
            insertIndex = insertPlainParagraph(body, insertIndex, "修复建议", true, null);
            insertIndex = insertContentParagraph(document, body, insertIndex, resolveRepairRemediation(vuln));
            insertIndex = insertPlainParagraph(body, insertIndex, "", false, null);
        }

        clearVulnRestMarker(document);
    }

    private int insertPlainParagraph(CTBody body, int insertIndex, String text, boolean bold, String styleId) {
        CTP ctp = CTP.Factory.newInstance();
        if (styleId != null) {
            CTPPr pPr = ctp.addNewPPr();
            pPr.addNewPStyle().setVal(styleId);
        }
        CTR run = ctp.addNewR();
        CTText ctText = run.addNewT();
        ctText.setStringValue(text != null ? text : "");
        if (bold) {
            run.addNewRPr().addNewB().setVal(true);
            run.getRPr().addNewSz().setVal(BigInteger.valueOf(24));
        }
        body.getPList().add(insertIndex, ctp);
        return insertIndex + 1;
    }

    private int insertContentParagraph(XWPFDocument document, CTBody body, int insertIndex, String content) {
        String text = content != null ? content.replace("\n", "\r\n") : "";
        // Prefer direct CTP text write — wrapping a detached CTP in XWPFParagraph can drop runs.
        if (!text.contains("![")) {
            return insertPlainParagraph(body, insertIndex, text, false, null);
        }

        // XmlBeans copies the element when it is added to the body list, so the
        // paragraph must be fully built (text runs + picture runs) while still
        // detached; mutating it after the add would be silently dropped.
        CTP ctp = CTP.Factory.newInstance();
        java.util.regex.Matcher matcher = MARKDOWN_IMAGE_PATTERN.matcher(text);
        int lastIndex = 0;
        while (matcher.find()) {
            String before = text.substring(lastIndex, matcher.start());
            if (!before.isEmpty()) {
                appendTextRun(ctp, before);
            }
            String imageUrl = matcher.group(2);
            try {
                System.setProperty("upload.folder", this.uploadFolder);
                byte[] imageBytes = ImageUtils.loadImageFromUrl(imageUrl);
                String imageExtension = ImageUtils.getImageExtension(imageUrl);
                XWPFParagraph paragraph = new XWPFParagraph(ctp, document);
                XWPFRun imageRun = paragraph.createRun();
                ImageUtils.insertImage(document, imageRun, imageBytes, imageExtension, 560, -1);
            } catch (IOException e) {
                logger.error("Failed to insert image in cloned block: {}", imageUrl, e);
                appendTextRun(ctp, "[Image failed to load: " + imageUrl + "]");
            }
            lastIndex = matcher.end();
        }
        if (lastIndex < text.length()) {
            appendTextRun(ctp, text.substring(lastIndex));
        }
        body.getPList().add(insertIndex, ctp);
        return insertIndex + 1;
    }

    private void appendTextRun(CTP ctp, String text) {
        if (text == null || text.isEmpty()) {
            return;
        }
        String[] lines = text.split("\r\n|\n|\r", -1);
        for (int i = 0; i < lines.length; i++) {
            CTR run = ctp.addNewR();
            CTText ctText = run.addNewT();
            ctText.setStringValue(lines[i]);
            if (i < lines.length - 1) {
                run.addNewBr();
            }
        }
    }

    private void clearVulnRestMarker(XWPFDocument document) {
        BiFunction<XWPFRun, String, String> clear = (run, runText) -> {
            if (runText == null) {
                return null;
            }
            return runText.replace("${VulnRest}", "");
        };
        for (XWPFParagraph paragraph : document.getParagraphs()) {
            replaceVariablesInParagraph(paragraph, clear);
        }
    }

    private byte[] updateTocWithSpire(byte[] docxBytes) {
        try {
            logger.info("Updating table of contents using Spire.Doc");
            System.setProperty("java.awt.headless", "true");
            try {
                ClassPathResource arialFontResource = new ClassPathResource("fonts/Arial.ttf");
                ClassPathResource arialBoldResource = new ClassPathResource("fonts/Arial Bold.ttf");
                ClassPathResource arialItalicResource = new ClassPathResource("fonts/Arial Italic.ttf");
                ClassPathResource arialBoldItalicResource = new ClassPathResource("fonts/Arial Bold Italic.ttf");
                InputStream arialFontStream = arialFontResource.getInputStream();
                InputStream arialBoldStream = arialBoldResource.getInputStream();
                InputStream arialItalicStream = arialItalicResource.getInputStream();
                InputStream arialBoldItalicStream = arialBoldItalicResource.getInputStream();
                com.spire.doc.Document.setGlobalCustomFonts(new InputStream[] {
                        arialFontStream, arialBoldStream, arialItalicStream, arialBoldItalicStream
                });
            } catch (Exception e) {
                logger.error("Failed to load Arial fonts: {}", e.getMessage(), e);
            }

            com.spire.doc.Document spireDoc = new com.spire.doc.Document();
            spireDoc.loadFromStream(new ByteArrayInputStream(docxBytes), com.spire.doc.FileFormat.Docx);
            try {
                spireDoc.updateTableOfContents();
            } catch (Exception e) {
                logger.error("Failed to update TOC: {}", e.getMessage(), e);
                throw e;
            }
            ByteArrayOutputStream spireOutputStream = new ByteArrayOutputStream();
            spireDoc.saveToStream(spireOutputStream, com.spire.doc.FileFormat.Docx);
            spireDoc.close();
            return spireOutputStream.toByteArray();
        } catch (Exception e) {
            logger.error("Failed to update table of contents with Spire.Doc: {}", e.getMessage(), e);
            return docxBytes;
        }
    }

    private void replaceVariablesInParagraph(XWPFParagraph paragraph,
            BiFunction<XWPFRun, String, String> replaceFunction) {
        StringBuilder combinedText = new StringBuilder();
        List<XWPFRun> runs = new ArrayList<>(paragraph.getRuns());
        for (XWPFRun run : runs) {
            String text = run.getText(0);
            if (text != null) {
                combinedText.append(text);
            }
        }

        String originalCombinedText = combinedText.toString();
        if (originalCombinedText.isEmpty()) {
            return;
        }

        XWPFRun originalReferenceRun = runs.isEmpty() ? null : runs.get(0);
        String newCombinedText = replaceFunction.apply(originalReferenceRun, originalCombinedText);
        if (newCombinedText == null || newCombinedText.equals(originalCombinedText)) {
            return;
        }

        XWPFRun referenceRun = null;
        if (originalReferenceRun != null) {
            referenceRun = paragraph.createRun();
            copyRunStyle(originalReferenceRun, referenceRun);
            paragraph.removeRun(paragraph.getRuns().size() - 1);
        }

        for (int i = runs.size() - 1; i >= 0; i--) {
            paragraph.removeRun(i);
        }

        processTextWithImages(paragraph, newCombinedText, referenceRun);

        if (originalCombinedText.contains("${vulnName}")) {
            try {
                paragraph.setStyle("Heading3");
            } catch (Exception e) {
                logger.warn("Failed to set Heading3 style: {}", e.getMessage());
            }
        }
    }

    private void replaceGlobalVariablesInParagraph(XWPFParagraph paragraph,
            BiFunction<XWPFRun, String, String> replaceFunction) {
        List<XWPFRun> runs = new ArrayList<>(paragraph.getRuns());
        int i = 0;
        while (i < runs.size()) {
            XWPFRun currentRun = runs.get(i);
            String currentText = currentRun.getText(0);
            if (currentText == null || !currentText.contains("$")) {
                i++;
                continue;
            }

            StringBuilder combinedText = new StringBuilder(currentText);
            List<XWPFRun> involvedRuns = new ArrayList<>();
            involvedRuns.add(currentRun);
            boolean foundCompleteVariable = false;
            int j = i + 1;
            while (j < runs.size() && !foundCompleteVariable) {
                XWPFRun nextRun = runs.get(j);
                String nextText = nextRun.getText(0);
                if (nextText == null) {
                    j++;
                    continue;
                }
                combinedText.append(nextText);
                involvedRuns.add(nextRun);
                if (nextText.contains("}")) {
                    foundCompleteVariable = true;
                }
                j++;
            }

            if (foundCompleteVariable) {
                String originalText = combinedText.toString();
                String replacedText = replaceFunction.apply(currentRun, originalText);
                if (replacedText != null && !replacedText.equals(originalText)) {
                    currentRun.setText(replacedText, 0);
                    for (int k = 1; k < involvedRuns.size(); k++) {
                        XWPFRun runToRemove = involvedRuns.get(k);
                        int indexToRemove = runs.indexOf(runToRemove);
                        if (indexToRemove != -1) {
                            paragraph.removeRun(indexToRemove);
                            runs.remove(indexToRemove);
                        }
                    }
                    i = 0;
                    continue;
                }
            }
            i++;
        }

        runs = new ArrayList<>(paragraph.getRuns());
        for (XWPFRun run : runs) {
            String text = run.getText(0);
            if (text != null) {
                String newText = replaceFunction.apply(run, text);
                if (newText != null && !newText.equals(text)) {
                    run.setText(newText, 0);
                }
            }
        }
    }

    private void replaceGlobalVariablesInTable(XWPFTable table, BiFunction<XWPFRun, String, String> replaceFunction) {
        for (XWPFTableRow row : table.getRows()) {
            for (XWPFTableCell cell : row.getTableCells()) {
                for (XWPFParagraph paragraph : cell.getParagraphs()) {
                    replaceGlobalVariablesInParagraph(paragraph, replaceFunction);
                }
            }
        }
    }

    private void replaceVariablesInTable(XWPFTable table, BiFunction<XWPFRun, String, String> replaceFunction) {
        for (XWPFTableRow row : table.getRows()) {
            for (XWPFTableCell cell : row.getTableCells()) {
                for (XWPFParagraph paragraph : cell.getParagraphs()) {
                    replaceVariablesInParagraph(paragraph, replaceFunction);
                }
            }
        }
    }

    private String formatDateToChineseYearMonth(Date date) {
        SimpleDateFormat yyyyMMFormat = new SimpleDateFormat("yyyyMM");
        String dateStr = yyyyMMFormat.format(date);
        String yearStr = dateStr.substring(0, 4);
        String monthStr = dateStr.substring(4, 6);
        StringBuilder chineseYear = new StringBuilder();
        for (char c : yearStr.toCharArray()) {
            chineseYear.append(digitToChinese(c));
        }
        String chineseMonth;
        switch (monthStr) {
            case "01":
                chineseMonth = "一";
                break;
            case "02":
                chineseMonth = "二";
                break;
            case "03":
                chineseMonth = "三";
                break;
            case "04":
                chineseMonth = "四";
                break;
            case "05":
                chineseMonth = "五";
                break;
            case "06":
                chineseMonth = "六";
                break;
            case "07":
                chineseMonth = "七";
                break;
            case "08":
                chineseMonth = "八";
                break;
            case "09":
                chineseMonth = "九";
                break;
            case "10":
                chineseMonth = "十";
                break;
            case "11":
                chineseMonth = "十一";
                break;
            case "12":
                chineseMonth = "十二";
                break;
            default:
                chineseMonth = "";
        }
        return chineseYear + "年" + chineseMonth + "月";
    }

    private char digitToChinese(char digit) {
        switch (digit) {
            case '0':
                return '零';
            case '1':
                return '一';
            case '2':
                return '二';
            case '3':
                return '三';
            case '4':
                return '四';
            case '5':
                return '五';
            case '6':
                return '六';
            case '7':
                return '七';
            case '8':
                return '八';
            case '9':
                return '九';
            default:
                return digit;
        }
    }

    private void applyStyledText(XWPFParagraph paragraph, String text, XWPFRun referenceRun) {
        if (text == null) {
            return;
        }
        // Preserve newlines as separate breaks
        String[] lines = text.split("\r\n|\n|\r", -1);
        for (int lineIdx = 0; lineIdx < lines.length; lineIdx++) {
            XWPFRun textRun = paragraph.createRun();
            if (referenceRun != null) {
                copyRunStyle(referenceRun, textRun);
            }
            textRun.setText(lines[lineIdx]);
            if (lineIdx < lines.length - 1) {
                textRun.addBreak();
            }
        }
    }

    private void copyRunStyle(XWPFRun source, XWPFRun target) {
        try {
            if (source != null && target != null) {
                org.openxmlformats.schemas.wordprocessingml.x2006.main.CTRPr rPr = source.getCTR().getRPr();
                if (rPr != null) {
                    org.openxmlformats.schemas.wordprocessingml.x2006.main.CTRPr newRPr =
                            (org.openxmlformats.schemas.wordprocessingml.x2006.main.CTRPr) rPr.copy();
                    target.getCTR().setRPr(newRPr);
                }
            }
        } catch (Exception e) {
            logger.trace("Skip copying run style: {}", e.getMessage());
        }
    }

    private void processTableOfContents(XWPFDocument document) {
        logger.info("Processing table of contents at ${mulu} position");
        for (XWPFParagraph paragraph : document.getParagraphs()) {
            String paragraphText = paragraph.getText();
            if (paragraphText != null && paragraphText.contains("${mulu}")) {
                BiFunction<XWPFRun, String, String> muluReplace = (run, runText) -> {
                    if (runText == null) {
                        return null;
                    }
                    return runText.replace("${mulu}", "");
                };
                replaceGlobalVariablesInParagraph(paragraph, muluReplace);

                CTP ctp = paragraph.getCTP();
                while (ctp.sizeOfRArray() > 0) {
                    ctp.removeR(0);
                }

                CTR fieldBeginCTR = ctp.addNewR();
                fieldBeginCTR.addNewFldChar().setFldCharType(STFldCharType.BEGIN);

                CTR instrCTR = ctp.addNewR();
                CTText instrText = instrCTR.addNewInstrText();
                instrText.setStringValue(" TOC \\o \"1-3\" \\h \\z \\u ");

                CTR fieldSepCTR = ctp.addNewR();
                fieldSepCTR.addNewFldChar().setFldCharType(STFldCharType.SEPARATE);

                CTR tocTextCTR = ctp.addNewR();
                CTText tocPlaceholder = tocTextCTR.addNewT();
                tocPlaceholder.setStringValue("目录");

                CTR fieldEndCTR = ctp.addNewR();
                fieldEndCTR.addNewFldChar().setFldCharType(STFldCharType.END);

                logger.info("Table of contents field added at ${mulu} position");
                break;
            }
        }
    }

    private void processTextWithImages(XWPFParagraph paragraph, String text, XWPFRun referenceRun) {
        if (text == null || text.isEmpty() || !text.contains("![")) {
            applyStyledText(paragraph, text, referenceRun);
            return;
        }

        java.util.regex.Matcher matcher = MARKDOWN_IMAGE_PATTERN.matcher(text);
        int lastIndex = 0;
        while (matcher.find()) {
            String textBeforeImage = text.substring(lastIndex, matcher.start());
            if (!textBeforeImage.isEmpty()) {
                applyStyledText(paragraph, textBeforeImage, referenceRun);
            }
            String imageUrl = matcher.group(2);
            try {
                System.setProperty("upload.folder", this.uploadFolder);
                byte[] imageBytes = ImageUtils.loadImageFromUrl(imageUrl);
                String imageExtension = ImageUtils.getImageExtension(imageUrl);
                XWPFRun imageRun = paragraph.createRun();
                if (referenceRun != null) {
                    copyRunStyle(referenceRun, imageRun);
                }
                ImageUtils.insertImage(paragraph.getDocument(), imageRun, imageBytes, imageExtension, 560, -1);
                XWPFRun newlineRun = paragraph.createRun();
                newlineRun.addBreak();
            } catch (IOException e) {
                logger.error("Failed to insert image: {}", imageUrl, e);
                XWPFRun errorRun = paragraph.createRun();
                if (referenceRun != null) {
                    copyRunStyle(referenceRun, errorRun);
                }
                errorRun.setText("[Image failed to load: " + imageUrl + "]");
            }
            lastIndex = matcher.end();
        }
        if (lastIndex < text.length()) {
            applyStyledText(paragraph, text.substring(lastIndex), referenceRun);
        }
    }

    private void addPageNumbers(XWPFDocument document) {
        // New template already includes page number fields in footer; avoid duplicating.
        if (document.getFooterList() != null && !document.getFooterList().isEmpty()) {
            logger.info("Template already has footers; skip adding extra page numbers");
            return;
        }
        try {
            XWPFFooter footer = document.createFooter(HeaderFooterType.DEFAULT);
            XWPFParagraph paragraph = footer.createParagraph();
            paragraph.setAlignment(ParagraphAlignment.CENTER);
            XWPFRun run = paragraph.createRun();
            run.setText("第 ");
            paragraph.getCTP().addNewR().addNewFldChar().setFldCharType(STFldCharType.BEGIN);
            CTR pageInstr = paragraph.getCTP().addNewR();
            pageInstr.addNewInstrText().setStringValue(" PAGE ");
            paragraph.getCTP().addNewR().addNewFldChar().setFldCharType(STFldCharType.END);
            XWPFRun endRun = paragraph.createRun();
            endRun.setText(" 页");
        } catch (Exception e) {
            logger.warn("Failed to add page numbers: {}", e.getMessage());
        }
    }

    private boolean hasRetestData(Vulnerability vuln) {
        if (vuln.getRetestContent() != null && !vuln.getRetestContent().trim().isEmpty()) {
            return true;
        }
        String content = vuln.getVulContent();
        return content != null && content.contains(RETEST_MARKER);
    }

    private String resolveExportVulContent(Vulnerability vuln) {
        boolean isRetest = Boolean.TRUE.equals(exportIsRetest.get());
        if (isRetest) {
            return buildRetestExportContent(vuln);
        }
        if (vuln.getRetestContent() != null && !vuln.getRetestContent().trim().isEmpty()) {
            return vuln.getVulContent() != null ? vuln.getVulContent() : "";
        }
        String content = vuln.getVulContent();
        if (content != null && content.contains(RETEST_MARKER)) {
            return content.substring(0, content.indexOf(RETEST_MARKER)).trim();
        }
        return content != null ? content : "";
    }

    private String buildRetestExportContent(Vulnerability vuln) {
        if (vuln.getRetestContent() != null && !vuln.getRetestContent().trim().isEmpty()) {
            StringBuilder sb = new StringBuilder();
            if (vuln.getRetestResult() != null && !vuln.getRetestResult().trim().isEmpty()) {
                sb.append("复测结果：").append(formatRetestResult(vuln.getRetestResult())).append("\r\n");
            }
            if (vuln.getRetestDate() != null && !vuln.getRetestDate().trim().isEmpty()) {
                sb.append("复测时间：").append(vuln.getRetestDate()).append("\r\n\r\n");
            }
            sb.append(vuln.getRetestContent());
            return sb.toString();
        }
        String content = vuln.getVulContent();
        if (content != null && content.contains(RETEST_MARKER)) {
            return content.substring(content.indexOf(RETEST_MARKER)).trim();
        }
        return "";
    }

    private String formatRetestResult(String result) {
        if (result == null) {
            return "";
        }
        switch (result) {
            case "passed":
                return "通过";
            case "failed":
                return "未通过";
            case "partial":
                return "部分修复";
            default:
                return result;
        }
    }

    private String nullToEmpty(String value) {
        return value == null ? "" : value;
    }
}
