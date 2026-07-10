package com.audit.service;

import com.audit.model.Report;
import com.audit.model.Vulnerability;
import com.audit.model.OwaspTop10;
import com.audit.repository.ReportRepository;
import com.audit.repository.VulnerabilityRepository;
import com.audit.repository.OwaspTop10Repository;
import com.audit.util.ImageUtils;
import org.apache.poi.xwpf.usermodel.*;
import org.apache.poi.wp.usermodel.HeaderFooterType;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.*;
import org.apache.xmlbeans.impl.xb.xmlschema.SpaceAttribute;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.stereotype.Service;

import java.io.*;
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

    // Regular expression to match Markdown image links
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

    // File upload folder configuration
    @org.springframework.beans.factory.annotation.Value("${upload.folder}")
    private String uploadFolder;

    // Get all reports
    public List<Report> getAllReports() {
        return reportRepository.findAll();
    }

    // Get report by ID
    public Optional<Report> getReportById(Long id) {
        return reportRepository.findById(id);
    }

    // Create a new report
    public Report createReport(Report report) {
        return reportRepository.save(report);
    }

    // Update report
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

    // Delete report
    public void deleteReport(Long id) {
        reportRepository.deleteById(id);
    }

    // Get reports by status
    public List<Report> getReportsByStatus(String status) {
        return reportRepository.findByStatus(status);
    }

    // Get reports by severity
    public List<Report> getReportsBySeverity(String severity) {
        return reportRepository.findBySeverity(severity);
    }

    // Get report by name
    public Optional<Report> getReportByName(String name) {
        return reportRepository.findByName(name);
    }

    // Export report using DOCX template
    public byte[] exportReport(String systemName, String systemVersion, String discoveryType, boolean isRetest)
            throws IOException, ParseException {
        logger.info("Exporting report for systemName: {}, systemVersion: {}, discoveryType: {}", systemName,
                systemVersion, discoveryType);

        // Set upload folder system property for ImageUtils to use throughout the export
        System.setProperty("upload.folder", this.uploadFolder);
        logger.info("Set upload.folder system property: {}", this.uploadFolder);

        // Load template file from classpath
        Resource resource = new ClassPathResource("templates/模版.docx");
        InputStream templateInputStream = resource.getInputStream();

        // Create a copy of the template in memory using Apache POI
        XWPFDocument document = new XWPFDocument(templateInputStream);
        exportIsRetest.set(isRetest);
        try {

        // Get all vulnerabilities for the given system and discoveryType, excluding
        // "未发现漏洞" records
        List<Vulnerability> vulnerabilities;
        if (discoveryType != null && !discoveryType.isEmpty()) {
            vulnerabilities = vulnerabilityRepository.findRealBySystemNameAndSystemVersionAndDiscoveryType(
                    systemName, systemVersion, discoveryType);
        } else {
            vulnerabilities = vulnerabilityRepository.findRealBySystemNameAndSystemVersion(
                    systemName, systemVersion);
        }
        logger.info("Found {} vulnerabilities for system {} version {} with discoveryType {}", vulnerabilities.size(),
                systemName, systemVersion, discoveryType);

        if (isRetest) {
            List<Vulnerability> retested = new ArrayList<>();
            for (Vulnerability vuln : vulnerabilities) {
                if (hasRetestData(vuln)) {
                    retested.add(vuln);
                }
            }
            vulnerabilities = retested;
            logger.info("Retest export: {} vulnerabilities with retest data", vulnerabilities.size());
        }

        // Calculate vulnerability statistics
        int totalVulnCount = vulnerabilities.size();
        int highSeverityCount = 0;
        int mediumSeverityCount = 0;
        int lowSeverityCount = 0;

        // 判断各漏洞等级漏洞数
        for (Vulnerability vuln : vulnerabilities) {
            if (vuln.getSeverity() != null) {
                String severity = vuln.getSeverity().trim();
                if ("高危".equals(severity) || "High".equalsIgnoreCase(severity)) {
                    highSeverityCount++;
                } else if ("中危".equals(severity) || "Medium".equalsIgnoreCase(severity)) {
                    mediumSeverityCount++;
                } else if ("低危".equals(severity) || "Low".equalsIgnoreCase(severity)) {
                    lowSeverityCount++;
                }
            }
        }

        logger.info("Vulnerability statistics - High: {}, Medium: {}, Low: {}", highSeverityCount, mediumSeverityCount,
                lowSeverityCount);

        // Generate vulnerability statistics text
        StringBuilder totalVulnText = new StringBuilder();
        if (totalVulnCount == 0) {
            totalVulnText.append("版本未发现新增安全漏洞");
        } else {
            totalVulnText.append(totalVulnCount).append("个漏洞");
            totalVulnText.append("，分别为");

            boolean hasPrevious = false;
            if (highSeverityCount > 0) {
                totalVulnText.append(highSeverityCount).append("个高危");
                hasPrevious = true;
            }

            if (mediumSeverityCount > 0) {
                if (hasPrevious) {
                    totalVulnText.append("、");
                }
                totalVulnText.append(mediumSeverityCount).append("个中危");
                hasPrevious = true;
            }

            if (lowSeverityCount > 0) {
                if (hasPrevious) {
                    totalVulnText.append("、");
                }
                totalVulnText.append(lowSeverityCount).append("个低危");
            }
        }

        logger.info("Generated totalVuln text: {}", totalVulnText.toString());

        // Calculate earliest and latest discovery dates
        String earliestDiscoveryDate = null;
        String latestDiscoveryDate = null;
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd");
        SimpleDateFormat chineseMonthYearFormat = new SimpleDateFormat("yyyy年MM月");
        final String[] timeValues = { "", "", "" }; // 0: startTime, 1: endTime, 2: chineseEndTime

        if (!vulnerabilities.isEmpty()) {
            // Initialize with first vulnerability's discovery date
            earliestDiscoveryDate = vulnerabilities.get(0).getDiscoveryDate();
            latestDiscoveryDate = vulnerabilities.get(0).getDiscoveryDate();

            // Format dates
            String startTime = earliestDiscoveryDate;
            String endTime = latestDiscoveryDate;
            // Format Chinese month and year (e.g., "二零二五年十二月")
            String chineseEndTime = "";
            try {
                chineseEndTime = formatDateToChineseYearMonth(sdf.parse(latestDiscoveryDate));
            } catch (Exception e) {
                chineseEndTime = latestDiscoveryDate;
            }
            timeValues[0] = startTime;
            timeValues[1] = endTime;
            timeValues[2] = chineseEndTime;

            logger.info("Earliest discovery date: {}, Latest discovery date: {}, Chinese end time: {}", startTime,
                    endTime, chineseEndTime);
        }

        // Process project name and system version first (these are global variables)
        logger.info("Processing global variables: projectName, systemVersion, startTime, endTime...");

        // Create a replacement function for global variables
        BiFunction<XWPFRun, String, String> globalReplaceFunction = (run, runText) -> {
            if (runText == null)
                return null;
            String newText = runText;
            newText = newText.replace("${projectName}", systemName); // 仅替换原始值，无标签
            newText = newText.replace("${systemVersion}", systemVersion); // 仅替换原始值，无标签
            newText = newText.replace("${startTime}", timeValues[0]); // 替换最早发现时间
            newText = newText.replace("${endTime}", timeValues[1]); // 替换最迟发现时间
            newText = newText.replace("${time}", timeValues[2]); // 替换为中文年月格式的最迟发现时间
            // newText = newText.replace("${totalVuln}", totalVulnText.toString()); //
            // 替换漏洞统计
            newText = newText.replace("${discoveryType}", discoveryType != null ? discoveryType : "");
            if (totalVulnCount > 0) {
                newText = newText.replace("${Conclusion}", "通过" + discoveryType + "，发现系统存在" + totalVulnText + "安全漏洞。");
            } else {
                newText = newText.replace("${Conclusion}", "通过" + discoveryType + "，系统版本未发现新增安全漏洞。");
            }

            // 替换发现类型
            if (discoveryType.equals("代码审计")) {
                newText = newText.replace("${toolName}", "IDEA");
                newText = newText.replace("${toolFunc}", "进行代码审阅");
                newText = newText.replace("${toolAddr}", "http://www.jebrains.com.cn/idea");
            } else if (discoveryType.equals("渗透测试")) {
                newText = newText.replace("${toolName}", "Netcat");
                newText = newText.replace("${toolFunc}", "端口连接，数据提交");
                newText = newText.replace("${toolAddr}", "https://nmap.org/download.html");
            }
            return newText;
        };

        // Process headers to replace global variables
        for (XWPFHeaderFooter header : document.getHeaderList()) {
            for (XWPFParagraph paragraph : header.getParagraphs()) {
                replaceGlobalVariablesInParagraph(paragraph, globalReplaceFunction);
            }

            // Process tables in headers
            for (XWPFTable table : header.getTables()) {
                replaceGlobalVariablesInTable(table, globalReplaceFunction);
            }
        }

        // Process paragraphs to replace global variables
        for (XWPFParagraph paragraph : document.getParagraphs()) {
            replaceGlobalVariablesInParagraph(paragraph, globalReplaceFunction);
        }

        // Process tables to replace global variables
        for (XWPFTable table : document.getTables()) {
            replaceGlobalVariablesInTable(table, globalReplaceFunction);
        }

        logger.info("Global variables processing complete.");

        // Process vulnerabilities
        if (!vulnerabilities.isEmpty()) {
            logger.info("Processing {} vulnerabilities...", vulnerabilities.size());

            // First, process the first vulnerability using the template variables
            Vulnerability firstVuln = vulnerabilities.get(0);
            logger.info("Processing first vulnerability: {}", firstVuln.getName());

            // Create replacement function for the first vulnerability
            BiFunction<XWPFRun, String, String> firstVulnReplaceFunction = createVulnerabilityReplaceFunction(
                    firstVuln);

            // Replace variables for the first vulnerability
            for (XWPFParagraph paragraph : document.getParagraphs()) {
                replaceVariablesInParagraph(paragraph, firstVulnReplaceFunction);
            }

            // Process tables for the first vulnerability
            for (XWPFTable table : document.getTables()) {
                replaceVariablesInTable(table, firstVulnReplaceFunction);
            }

            // If there are more vulnerabilities, add them after the first one's
            // repairRemediation
            if (vulnerabilities.size() >= 1) {
                logger.info("Adding {} additional vulnerabilities...", vulnerabilities.size() - 1);

                // Find the position to insert additional vulnerabilities
                // We need to find the paragraph with "修复建议：" text
                List<XWPFParagraph> paragraphs = document.getParagraphs();
                int insertIndex = -1;

                // Iterate through all paragraphs to find the repairRemediation paragraph
                for (int i = 0; i < paragraphs.size(); i++) {
                    String text = paragraphs.get(i).getText();
                    if (text != null && text.contains("修复建议：")) {
                        insertIndex = i + 1; // Insert after the repairRemediation paragraph
                        break;
                    }
                }

                // If we found the position, use XML operations to insert additional
                // vulnerabilities
                if (insertIndex != -1) {
                    CTDocument1 ctdoc = document.getDocument();
                    CTBody body = ctdoc.getBody();

                    // Adjust insertIndex to CTBody's paragraph list (they might be different due to
                    // headers/footers)
                    List<CTP> ctParagraphs = body.getPList();
                    int ctInsertIndex = -1;

                    for (int i = 0; i < ctParagraphs.size(); i++) {
                        XWPFParagraph para = new XWPFParagraph(ctParagraphs.get(i), document);
                        String text = para.getText();
                        if (text != null && text.contains("修复建议：")) {
                            ctInsertIndex = i + 1; // Insert after the repairRemediation paragraph
                            break;
                        }
                    }

                    if (ctInsertIndex != -1) {
                        // Process additional vulnerabilities (starting from index 1)
                        for (int i = 1; i < vulnerabilities.size(); i++) {
                            Vulnerability vuln = vulnerabilities.get(i);
                            int vulnIndex = i + 1; // Index for variables (1-based)

                            logger.info("Adding vulnerability {}: {}", vulnIndex, vuln.getName());

                            // 1. Create vulnerability name paragraph (标题3样式)
                            CTP vulnNameCTP = CTP.Factory.newInstance();
                            CTPPr pPr = vulnNameCTP.addNewPPr();
                            pPr.addNewPStyle().setVal("4"); // Use style 4 (标题3)

                            CTR run = vulnNameCTP.addNewR();
                            CTText text = run.addNewT();
                            text.setStringValue(vuln.getName());

                            // Set font properties - use the font size from 标题3.docx (15pt = 30 half-points)
                            CTRPr rPr = run.addNewRPr();
                            rPr.addNewB().setVal(true); // Bold
                            rPr.addNewSz().setVal(BigInteger.valueOf(30)); // Font size: 15pt (30 half-points)

                            // Insert the paragraph
                            body.getPList().add(ctInsertIndex, vulnNameCTP);
                            ctInsertIndex++;

                            // 2. Create problem description paragraph
                            CTP problemDescCTP = CTP.Factory.newInstance();
                            // Set first line indent (2 characters = 200 twentieths of a point)
                            CTPPr problemDescPPr = problemDescCTP.addNewPPr();
                            CTInd problemDescInd = problemDescPPr.addNewInd();
                            problemDescInd.setFirstLine(BigInteger.valueOf(200));

                            // Get problem description from OWASP
                            String problemDescription = "";
                            logger.info("Vulnerability {} type: {}", vulnIndex, vuln.getType());
                            if (vuln.getType() != null) {
                                try {
                                    String typeName = vuln.getType();
                                    logger.info("Vulnerability {} typeName: {}", vulnIndex, typeName);
                                    Optional<OwaspTop10> owaspOpt = owaspTop10Repository.findByName(typeName);
                                    if (owaspOpt.isPresent()) {
                                        OwaspTop10 owasp = owaspOpt.get();
                                        problemDescription = owasp.getDescription().replace("\n", "\r\n");
                                        logger.info("Vulnerability {} got problem description: {}", vulnIndex,
                                                problemDescription.length() > 50
                                                        ? problemDescription.substring(0, 50) + "..."
                                                        : problemDescription);
                                    } else {
                                        logger.warn("No OWASP Top 10 entry found for typeName: {}", typeName);
                                    }
                                } catch (Exception e) {
                                    logger.warn("Error processing vulnerability type: {}", vuln.getType(), e);
                                }
                            } else {
                                logger.warn("Vulnerability {} has null type", vulnIndex);
                            }

                            // Create problem description title run with bold and underline (不含冒号)
                            CTR problemDescTitleRun = problemDescCTP.addNewR();
                            CTText problemDescTitleText = problemDescTitleRun.addNewT();
                            problemDescTitleText.setStringValue("问题描述");

                            // Set title style: bold and underline
                            CTRPr problemDescTitleRPr = problemDescTitleRun.addNewRPr();
                            problemDescTitleRPr.addNewB().setVal(true); // Bold
                            problemDescTitleRPr.addNewU().setVal(STUnderline.SINGLE); // Underline

                            // Create colon run without underline
                            CTR problemDescColonRun = problemDescCTP.addNewR();
                            CTText problemDescColonText = problemDescColonRun.addNewT();
                            problemDescColonText.setStringValue(":");

                            // Set colon style: bold only, no underline
                            CTRPr problemDescColonRPr = problemDescColonRun.addNewRPr();
                            problemDescColonRPr.addNewB().setVal(true); // Bold

                            // Insert the title paragraph first
                            body.getPList().add(ctInsertIndex, problemDescCTP);
                            ctInsertIndex++;

                            // Create problem description content run
                            if (!problemDescription.isEmpty()) {
                                // Create a new paragraph for the content with 4-character first line indent
                                CTP problemDescContentCTP = CTP.Factory.newInstance();
                                CTPPr problemDescContentPPr = problemDescContentCTP.addNewPPr();
                                CTInd problemDescContentInd = problemDescContentPPr.addNewInd();
                                problemDescContentInd.setFirstLine(BigInteger.valueOf(400)); // 4 characters = 400
                                                                                             // twentieths of a point

                                CTR problemDescContentRun = problemDescContentCTP.addNewR();
                                CTText problemDescContentText = problemDescContentRun.addNewT();
                                problemDescContentText.setStringValue(problemDescription);

                                // Insert the content paragraph after the title paragraph
                                body.getPList().add(ctInsertIndex, problemDescContentCTP);
                                ctInsertIndex++;
                            }

                            // 3. Create vulContent (测试过程) paragraph
                            CTP vulContentCTP = CTP.Factory.newInstance();
                            // Set first line indent (2 characters = 200 twentieths of a point)
                            CTPPr vulContentPPr = vulContentCTP.addNewPPr();
                            CTInd vulContentInd = vulContentPPr.addNewInd();
                            vulContentInd.setFirstLine(BigInteger.valueOf(200));

                            String vulContent = resolveExportVulContent(vuln).replace("\n", "\r\n");

                            // Create test process title run with bold and underline (不含冒号)
                            CTR vulContentTitleRun = vulContentCTP.addNewR();
                            CTText vulContentTitleText = vulContentTitleRun.addNewT();
                            vulContentTitleText.setStringValue("测试过程");

                            // Set title style: bold and underline
                            CTRPr vulContentTitleRPr = vulContentTitleRun.addNewRPr();
                            vulContentTitleRPr.addNewB().setVal(true); // Bold
                            vulContentTitleRPr.addNewU().setVal(STUnderline.SINGLE); // Underline

                            // Create colon run without underline
                            CTR vulContentColonRun = vulContentCTP.addNewR();
                            CTText vulContentColonText = vulContentColonRun.addNewT();
                            vulContentColonText.setStringValue(":");

                            // Set colon style: bold only, no underline
                            CTRPr vulContentColonRPr = vulContentColonRun.addNewRPr();
                            vulContentColonRPr.addNewB().setVal(true); // Bold

                            // Insert the title paragraph first
                            body.getPList().add(ctInsertIndex, vulContentCTP);
                            ctInsertIndex++;

                            // Create test process content run
                            if (!vulContent.isEmpty()) {
                                // Process the content with image handling
                                try {
                                    // Set upload folder path for ImageUtils
                                    System.setProperty("upload.folder", this.uploadFolder);

                                    // Create a new CTP object for the content
                                    CTP contentCTP = CTP.Factory.newInstance();

                                    // Set first line indent (4 characters = 400 twentieths of a point)
                                    CTPPr contentPPr = contentCTP.addNewPPr();
                                    CTInd contentInd = contentPPr.addNewInd();
                                    contentInd.setFirstLine(BigInteger.valueOf(400));

                                    // Create a new XWPFParagraph from the CTP object without adding it to the
                                    // document
                                    XWPFParagraph contentParagraph = new XWPFParagraph(contentCTP, document);

                                    // Process text with images
                                    processTextWithImages(contentParagraph, vulContent, null);

                                    // Insert the content paragraph after the title paragraph
                                    body.getPList().add(ctInsertIndex, contentCTP);
                                    ctInsertIndex++;
                                } catch (Exception e) {
                                    // Fallback to plain text if image processing fails
                                    logger.error("Failed to process content with images for vulnerability: {}",
                                            vuln.getName(), e);

                                    // Create a new paragraph for the content with 4-character first line indent
                                    CTP vulContentContentCTP = CTP.Factory.newInstance();
                                    CTPPr vulContentContentPPr = vulContentContentCTP.addNewPPr();
                                    CTInd vulContentContentInd = vulContentContentPPr.addNewInd();
                                    vulContentContentInd.setFirstLine(BigInteger.valueOf(400)); // 4 characters = 400
                                                                                                // twentieths of a point

                                    CTR vulContentContentRun = vulContentContentCTP.addNewR();
                                    CTText vulContentContentText = vulContentContentRun.addNewT();
                                    vulContentContentText.setStringValue(vulContent);

                                    // Insert the content paragraph after the title paragraph
                                    body.getPList().add(ctInsertIndex, vulContentContentCTP);
                                    ctInsertIndex++;
                                }
                            }

                            // 4. Create vulnSeverity (风险程度) paragraph
                            CTP vulnSeverityCTP = CTP.Factory.newInstance();
                            // Set first line indent (2 characters = 200 twentieths of a point)
                            CTPPr vulnSeverityPPr = vulnSeverityCTP.addNewPPr();
                            CTInd vulnSeverityInd = vulnSeverityPPr.addNewInd();
                            vulnSeverityInd.setFirstLine(BigInteger.valueOf(200));

                            // Get severity in Chinese
                            String severityCN = "";
                            if (vuln.getSeverity() != null) {
                                String severity = vuln.getSeverity().toUpperCase();
                                switch (severity) {
                                    case "HIGH":
                                    case "高危":
                                        severityCN = "高危";
                                        break;
                                    case "MEDIUM":
                                    case "中危":
                                    case "中":
                                        severityCN = "中危";
                                        break;
                                    case "LOW":
                                    case "低危":
                                    case "低":
                                        severityCN = "低危";
                                        break;
                                    default:
                                        severityCN = vuln.getSeverity();
                                }
                            }

                            // Create risk level title run with bold and underline (不含冒号)
                            CTR vulnSeverityTitleRun = vulnSeverityCTP.addNewR();
                            CTText vulnSeverityTitleText = vulnSeverityTitleRun.addNewT();
                            vulnSeverityTitleText.setStringValue("风险程度");

                            // Set title style: bold and underline
                            CTRPr vulnSeverityTitleRPr = vulnSeverityTitleRun.addNewRPr();
                            vulnSeverityTitleRPr.addNewB().setVal(true); // Bold
                            vulnSeverityTitleRPr.addNewU().setVal(STUnderline.SINGLE); // Underline

                            // Create colon run without underline
                            CTR vulnSeverityColonRun = vulnSeverityCTP.addNewR();
                            CTText vulnSeverityColonText = vulnSeverityColonRun.addNewT();
                            vulnSeverityColonText.setStringValue(":");

                            // Set colon style: bold only, no underline
                            CTRPr vulnSeverityColonRPr = vulnSeverityColonRun.addNewRPr();
                            vulnSeverityColonRPr.addNewB().setVal(true); // Bold

                            // Insert the title paragraph first
                            body.getPList().add(ctInsertIndex, vulnSeverityCTP);
                            ctInsertIndex++;

                            // Create risk level content run
                            if (!severityCN.isEmpty()) {
                                // Create a new paragraph for the content with 4-character first line indent
                                CTP vulnSeverityContentCTP = CTP.Factory.newInstance();
                                CTPPr vulnSeverityContentPPr = vulnSeverityContentCTP.addNewPPr();
                                CTInd vulnSeverityContentInd = vulnSeverityContentPPr.addNewInd();
                                vulnSeverityContentInd.setFirstLine(BigInteger.valueOf(400)); // 4 characters = 400
                                                                                              // twentieths of a point

                                CTR vulnSeverityContentRun = vulnSeverityContentCTP.addNewR();
                                CTText vulnSeverityContentText = vulnSeverityContentRun.addNewT();
                                vulnSeverityContentText.setStringValue(severityCN);

                                // Insert the content paragraph after the title paragraph
                                body.getPList().add(ctInsertIndex, vulnSeverityContentCTP);
                                ctInsertIndex++;
                            }

                            // 5. Create repairRemediation (修复建议) paragraph
                            CTP repairRemediationCTP = CTP.Factory.newInstance();
                            // Set first line indent (2 characters = 200 twentieths of a point)
                            CTPPr repairRemediationPPr = repairRemediationCTP.addNewPPr();
                            CTInd repairRemediationInd = repairRemediationPPr.addNewInd();
                            repairRemediationInd.setFirstLine(BigInteger.valueOf(200));

                            // Get repair remediation from OWASP
                            String repairRemediation = "";
                            if (vuln.getType() != null) {
                                try {
                                    String typeName = vuln.getType();
                                    Optional<OwaspTop10> owaspOpt = owaspTop10Repository.findByName(typeName);
                                    if (owaspOpt.isPresent()) {
                                        OwaspTop10 owasp = owaspOpt.get();
                                        repairRemediation = owasp.getRemediation() != null
                                                ? owasp.getRemediation().replace("\n", "\r\n")
                                                : "";
                                        logger.info("Vulnerability {} got repair remediation: {}", vulnIndex,
                                                repairRemediation.length() > 50
                                                        ? repairRemediation.substring(0, 50) + "..."
                                                        : repairRemediation);
                                    } else {
                                        logger.warn("No OWASP Top 10 entry found for typeName: {}", typeName);
                                    }
                                } catch (Exception e) {
                                    logger.warn("Error processing vulnerability remediation: {}", vuln.getType(), e);
                                }
                            } else {
                                logger.warn("Vulnerability {} has null type for repair remediation", vulnIndex);
                            }

                            // Create repair suggestion title run with bold and underline (不含冒号)
                            CTR repairRemediationTitleRun = repairRemediationCTP.addNewR();
                            CTText repairRemediationTitleText = repairRemediationTitleRun.addNewT();
                            repairRemediationTitleText.setStringValue("修复建议");

                            // Set title style: bold and underline
                            CTRPr repairRemediationTitleRPr = repairRemediationTitleRun.addNewRPr();
                            repairRemediationTitleRPr.addNewB().setVal(true); // Bold
                            repairRemediationTitleRPr.addNewU().setVal(STUnderline.SINGLE); // Underline

                            // Create colon run without underline
                            CTR repairRemediationColonRun = repairRemediationCTP.addNewR();
                            CTText repairRemediationColonText = repairRemediationColonRun.addNewT();
                            repairRemediationColonText.setStringValue(":");

                            // Set colon style: bold only, no underline
                            CTRPr repairRemediationColonRPr = repairRemediationColonRun.addNewRPr();
                            repairRemediationColonRPr.addNewB().setVal(true); // Bold

                            // Insert the title paragraph first
                            body.getPList().add(ctInsertIndex, repairRemediationCTP);
                            ctInsertIndex++;

                            // Create repair suggestion content run
                            if (!repairRemediation.isEmpty()) {
                                // Create a new paragraph for the content with 4-character first line indent
                                CTP repairRemediationContentCTP = CTP.Factory.newInstance();
                                CTPPr repairRemediationContentPPr = repairRemediationContentCTP.addNewPPr();
                                CTInd repairRemediationContentInd = repairRemediationContentPPr.addNewInd();
                                repairRemediationContentInd.setFirstLine(BigInteger.valueOf(400)); // 4 characters = 400
                                                                                                   // twentieths of a
                                                                                                   // point

                                CTR repairRemediationContentRun = repairRemediationContentCTP.addNewR();
                                CTText repairRemediationContentText = repairRemediationContentRun.addNewT();
                                repairRemediationContentText.setStringValue(repairRemediation);

                                // Insert the content paragraph after the title paragraph
                                body.getPList().add(ctInsertIndex, repairRemediationContentCTP);
                                ctInsertIndex++;
                            }

                            // 6. Add a blank line between vulnerabilities
                            if (i < vulnerabilities.size() - 1) {
                                CTP blankCTP = CTP.Factory.newInstance();
                                body.getPList().add(ctInsertIndex, blankCTP);
                                ctInsertIndex++;
                            }
                        }
                    }
                }
            }
        } else {
            logger.info("No vulnerabilities found for this system.");

            // Create a replacement function to clear all vulnerability variables
            BiFunction<XWPFRun, String, String> clearVulnFunction = (run, runText) -> {
                if (runText == null)
                    return null;
                String newText = runText;
                newText = newText.replace("${vulnName}", "版本未发现新增安全漏洞");
                newText = newText.replace("${problemDescription}", "");
                newText = newText.replace("${vulContent}", "");
                newText = newText.replace("${repairRemediation}", "");
                newText = newText.replace("${vulnSeverity}", "");
                return newText;
            };

            // Clear vulnerability variables in all paragraphs
            for (XWPFParagraph paragraph : document.getParagraphs()) {
                replaceVariablesInParagraph(paragraph, clearVulnFunction);
            }

            // Clear vulnerability variables in all tables
            for (XWPFTable table : document.getTables()) {
                replaceVariablesInTable(table, clearVulnFunction);
            }
        }

        logger.info("Vulnerability processing complete.");

        // Process the ${mulu} variable to add table of contents
        processTableOfContents(document);

        // Add page numbers to the document
        addPageNumbers(document);

        // Write the updated document to a byte array
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
        document.write(outputStream);
        document.close();
        templateInputStream.close();

        // Use Spire.Doc to update the table of contents
        byte[] docxBytes = outputStream.toByteArray();
        try {
            logger.info("Updating table of contents using Spire.Doc");

            // Try to set system properties to handle Arial font issue
            System.setProperty("java.awt.headless", "true");

            // Load Arial font from resources
            try {
                // Load font streams
                ClassPathResource arialFontResource = new ClassPathResource("fonts/Arial.ttf");
                ClassPathResource arialBoldResource = new ClassPathResource("fonts/Arial Bold.ttf");
                ClassPathResource arialItalicResource = new ClassPathResource("fonts/Arial Italic.ttf");
                ClassPathResource arialBoldItalicResource = new ClassPathResource("fonts/Arial Bold Italic.ttf");

                // Create input streams
                InputStream arialFontStream = arialFontResource.getInputStream();
                InputStream arialBoldStream = arialBoldResource.getInputStream();
                InputStream arialItalicStream = arialItalicResource.getInputStream();
                InputStream arialBoldItalicStream = arialBoldItalicResource.getInputStream();

                // Set global custom fonts
                com.spire.doc.Document.setGlobalCustomFonts(new InputStream[] {
                        arialFontStream,
                        arialBoldStream,
                        arialItalicStream,
                        arialBoldItalicStream
                });

                logger.info("Arial fonts loaded successfully");
            } catch (Exception e) {
                logger.error("Failed to load Arial fonts: {}", e.getMessage(), e);
            }

            // Load the document with Spire.Doc
            com.spire.doc.Document spireDoc = new com.spire.doc.Document();
            spireDoc.loadFromStream(new ByteArrayInputStream(docxBytes), com.spire.doc.FileFormat.Docx);

            // Try to update table of contents
            try {
                spireDoc.updateTableOfContents();
                logger.info("Table of contents updated successfully with Spire.Doc");
            } catch (Exception e) {
                logger.error("Failed to update TOC: {}", e.getMessage(), e);
                throw e;
            }

            // Save the updated document back to bytes
            ByteArrayOutputStream spireOutputStream = new ByteArrayOutputStream();
            spireDoc.saveToStream(spireOutputStream, com.spire.doc.FileFormat.Docx);
            spireDoc.close();

            logger.info("Table of contents updated successfully");
            return spireOutputStream.toByteArray();
        } catch (Exception e) {
            logger.error("Failed to update table of contents with Spire.Doc: {}", e.getMessage(), e);
            // Fall back to the original document if Spire.Doc update fails
            logger.info("Falling back to original document without updated TOC");
            return docxBytes;
        }
        } finally {
            exportIsRetest.remove();
        }
    }

    /**
     * Process a single vulnerability section, replacing all variables
     */
    private void processVulnerabilitySection(XWPFDocument document, int start, int end, Vulnerability vulnerability) {
        // Get all paragraphs in the document
        List<XWPFParagraph> paragraphs = document.getParagraphs();

        // Create replacement function for this vulnerability
        BiFunction<XWPFRun, String, String> vulnReplaceFunction = createVulnerabilityReplaceFunction(vulnerability);

        // Process paragraphs in the vulnerability section
        for (int i = start; i < end && i < paragraphs.size(); i++) {
            replaceVariablesInParagraph(paragraphs.get(i), vulnReplaceFunction);
        }

        // Process tables in the document (variables might be in tables too)
        for (XWPFTable table : document.getTables()) {
            replaceVariablesInTable(table, vulnReplaceFunction);
        }
    }

    /**
     * Copy a vulnerability section and process it for a new vulnerability
     */
    private int copyAndProcessVulnerabilitySection(XWPFDocument document, int start, int end, int insertPos,
            Vulnerability vulnerability) {
        // Get the original section paragraphs
        List<XWPFParagraph> originalParagraphs = document.getParagraphs();

        // Create a copy of the section paragraphs to avoid
        // ConcurrentModificationException
        List<XWPFParagraph> sectionParagraphs = new ArrayList<>(originalParagraphs.subList(start, end));

        // Create replacement function for this vulnerability
        BiFunction<XWPFRun, String, String> vulnReplaceFunction = createVulnerabilityReplaceFunction(vulnerability);

        // Copy each paragraph in the section
        for (XWPFParagraph originalPara : sectionParagraphs) {
            // Create a new paragraph at the end of the document
            XWPFParagraph newPara = document.createParagraph();

            // Copy the paragraph content and style
            copyParagraph(originalPara, newPara);

            // Replace variables in the new paragraph
            replaceVariablesInParagraph(newPara, vulnReplaceFunction);
        }

        // Return the new insert position
        return insertPos + (end - start);
    }

    /**
     * Copy a paragraph, preserving all styles and content
     */
    private void copyParagraph(XWPFParagraph source, XWPFParagraph target) {
        // Copy paragraph style
        if (source.getStyleID() != null) {
            target.setStyle(source.getStyleID());
        }

        // Copy paragraph properties
        target.getCTP().setPPr(source.getCTP().getPPr());

        // Copy all runs
        for (XWPFRun sourceRun : source.getRuns()) {
            XWPFRun targetRun = target.createRun();
            copyRun(sourceRun, targetRun);
        }
    }

    /**
     * Copy a run, preserving all styles and content
     */
    private void copyRun(XWPFRun source, XWPFRun target) {
        // Copy text
        target.setText(source.getText(0));

        // Copy character properties
        target.getCTR().setRPr(source.getCTR().getRPr());
    }

    /**
     * yle from one run to another, without copying text
     */
    private void copyRunStyle(XWPFRun source, XWPFRun target) {
        try {
            if (source != null && target != null) {
                // Get character properties safely
                org.openxmlformats.schemas.wordprocessingml.x2006.main.CTRPr rPr = source.getCTR().getRPr();
                if (rPr != null) {
                    // Copy properties by creating a new instance
                    org.openxmlformats.schemas.wordprocessingml.x2006.main.CTRPr newRPr = (org.openxmlformats.schemas.wordprocessingml.x2006.main.CTRPr) rPr
                            .copy();
                    target.getCTR().setRPr(newRPr);
                }
            }
        } catch (Exception e) {
            // Ignore XML disconnected exceptions - just don't copy the style
            logger.warn("Failed to copy run style: {}", e.getMessage());
        }
    }

    /**
     * Create a replacement function for a specific vulnerability
     */
    private BiFunction<XWPFRun, String, String> createVulnerabilityReplaceFunction(Vulnerability vulnerability) {
        return createVulnerabilityReplaceFunction(vulnerability, null);
    }

    /**
     * Create a replacement function for a specific vulnerability with optional
     * index
     * 
     * @param vulnerability The vulnerability to replace variables for
     * @param index         Optional index for variable names (e.g., "2" for
     *                      ${vulnName2})
     * @return Replacement function
     */
    /**
     * Convert severity string to Chinese format
     */
    private String convertSeverityToChinese(String severity) {
        if (severity == null)
            return "";
        String upperSeverity = severity.toUpperCase();
        switch (upperSeverity) {
            case "HIGH":
            case "高危":
                return "高危";
            case "MEDIUM":
            case "中危":
            case "中":
                return "中危";
            case "LOW":
            case "低危":
            case "低":
                return "低危";
            default:
                return severity;
        }
    }

    /**
     * Add 4-space indentation to text
     * If text is empty, returns empty string
     * Otherwise adds 4 spaces at the beginning and after the first newline
     */
    private String addIndentation(String text) {
        if (text == null || text.isEmpty())
            return "";
        return "" + text.replaceFirst("\r?\n", "\r\n");
    }

    private BiFunction<XWPFRun, String, String> createVulnerabilityReplaceFunction(Vulnerability vulnerability,
            Integer index) {
        return (run, runText) -> {
            if (runText == null)
                return null;
            String newText = runText;

            // Get variable suffix (empty string or index as string)
            String suffix = (index != null && index > 0) ? String.valueOf(index) : "";

            // Replace vulnName
            String vulnNameVar = "${vulnName" + suffix + "}";
            if (newText.contains(vulnNameVar) && vulnerability.getName() != null) {
                newText = newText.replace(vulnNameVar, vulnerability.getName());
            }

            // Replace vulnSeverity
            String vulnSeverityVar = "${vulnSeverity" + suffix + "}";
            if (newText.contains(vulnSeverityVar) && vulnerability.getSeverity() != null) {
                String severityCN = convertSeverityToChinese(vulnerability.getSeverity());
                String vulnSeverityText = "风险程度：\r\n    " + severityCN;
                newText = newText.replace(vulnSeverityVar, vulnSeverityText);
            }

            // Replace vulContent (preserve line breaks and images)
            String vulContentVar = "${vulContent" + suffix + "}";
            String exportContent = resolveExportVulContent(vulnerability);
            if (newText.contains(vulContentVar) && exportContent != null && !exportContent.isEmpty()) {
                String vulContent = exportContent.replace("\n", "\r\n");
                // Add 4-space indentation to the first line of vulContent
                String indentedVulContent = addIndentation(vulContent);
                // Create structured content matching the second vulnerability format
                String vulContentText = "测试过程：\r\n" + indentedVulContent;
                newText = newText.replace(vulContentVar, vulContentText);
            }

            // Replace problemDescription and repairRemediation from owaspTop10
            String problemDescriptionVar = "${problemDescription" + suffix + "}";
            String repairRemediationVar = "${repairRemediation" + suffix + "}";

            if ((newText.contains(problemDescriptionVar) || newText.contains(repairRemediationVar))
                    && vulnerability.getType() != null) {
                try {
                    String type = vulnerability.getType();
                    Optional<OwaspTop10> owaspOpt = owaspTop10Repository.findByName(type);
                    if (owaspOpt.isPresent()) {
                        OwaspTop10 owasp = owaspOpt.get();
                        if (newText.contains(problemDescriptionVar)) {
                            String description = owasp.getDescription().replace("\n", "\r\n");
                            String indentedDescription = addIndentation(description);
                            String problemDescText = "问题描述：\r\n" + indentedDescription;
                            newText = newText.replace(problemDescriptionVar, problemDescText);
                        }
                        if (newText.contains(repairRemediationVar)) {
                            // Replace with "修复建议：" + remediation with 4-space indentation
                            String remediation = owasp.getRemediation() != null ? owasp.getRemediation() : "";
                            // Add 4-space indentation to the first line of remediation
                            String indentedRemediation = addIndentation(remediation);
                            String repairText = "修复建议：\r\n" + indentedRemediation;
                            newText = newText.replace(repairRemediationVar, repairText);
                        }
                    }
                } catch (NumberFormatException e) {
                    logger.warn("Invalid type ID format: {}", vulnerability.getType());
                }
            }

            return newText;
        };
    }

    /**
     * Fallback method for processing vulnerabilities when section template is not
     * found
     */
    private void processVulnerabilitiesFallback(XWPFDocument document, List<Vulnerability> vulnerabilities) {
        // Prepare vulnerability variables
        StringBuilder vulnNamesBuilder = new StringBuilder();
        StringBuilder vulnContentsBuilder = new StringBuilder();
        StringBuilder vulnSeveritiesBuilder = new StringBuilder();
        StringBuilder problemDescriptionsBuilder = new StringBuilder();
        StringBuilder repairRemediationsBuilder = new StringBuilder();

        for (Vulnerability vuln : vulnerabilities) {
            // Append vulnerability name
            Optional.ofNullable(vuln.getName()).ifPresent(name -> vulnNamesBuilder.append(name).append("\n"));

            // Append vulnerability content
            String exportContent = resolveExportVulContent(vuln);
            if (exportContent != null && !exportContent.isEmpty()) {
                if (vulnContentsBuilder.length() > 0) {
                    vulnContentsBuilder.append("\n\n");
                }
                String vulContent = exportContent.replace("\n", "\r\n");
                String indentedVulContent = addIndentation(vulContent);
                String sectionTitle = Boolean.TRUE.equals(exportIsRetest.get()) ? "复测过程" : "测试过程";
                vulnContentsBuilder.append(sectionTitle).append("：\r\n").append(indentedVulContent);
            }

            // Append vulnerability severity
            Optional.ofNullable(vuln.getSeverity()).ifPresent(severity -> {
                if (vulnSeveritiesBuilder.length() > 0) {
                    vulnSeveritiesBuilder.append("\n");
                }
                String severityCN = convertSeverityToChinese(severity);
                vulnSeveritiesBuilder.append("风险程度：\r\n    ").append(severityCN);
            });

            // Append problem description and repair remediation from OWASP
            Optional.ofNullable(vuln.getType()).ifPresent(typeStr -> {
                try {
                    Optional<OwaspTop10> owaspOpt = owaspTop10Repository.findByName(typeStr);
                    owaspOpt.ifPresent(owasp -> {
                        if (problemDescriptionsBuilder.length() > 0) {
                            problemDescriptionsBuilder.append("\n\n");
                            repairRemediationsBuilder.append("\n\n");
                        }
                        problemDescriptionsBuilder.append(owasp.getDescription());

                        // Add repair remediation with proper formatting
                        String remediation = Optional.ofNullable(owasp.getRemediation()).orElse("");
                        String indentedRemediation = addIndentation(remediation);
                        repairRemediationsBuilder.append("修复建议：\r\n").append(indentedRemediation);
                    });
                } catch (Exception e) {
                    logger.warn("Error processing vulnerability type: {}", typeStr, e);
                }
            });
        }

        // Remove the last newline if there are any vulnerability names
        String vulnNames = vulnNamesBuilder.length() > 0 ? vulnNamesBuilder.substring(0, vulnNamesBuilder.length() - 1)
                : "";
        String vulnContents = vulnContentsBuilder.length() > 0 ? vulnContentsBuilder.toString() : "";
        String vulnSeverities = vulnSeveritiesBuilder.length() > 0
                ? vulnSeveritiesBuilder.substring(0, vulnSeveritiesBuilder.length() - 1)
                : "";
        String problemDescriptions = problemDescriptionsBuilder.length() > 0 ? problemDescriptionsBuilder.toString()
                : "";
        String repairRemediations = repairRemediationsBuilder.length() > 0 ? repairRemediationsBuilder.toString() : "";

        // Create a replacement function for all vulnerability variables
        BiFunction<XWPFRun, String, String> vulnReplaceFunction = (run, runText) -> {
            if (runText == null)
                return null;
            String newText = runText;
            newText = newText.replace("${vulnName}", vulnNames);
            newText = newText.replace("${problemDescription}", problemDescriptions);
            newText = newText.replace("${vulContent}", vulnContents);
            newText = newText.replace("${repairRemediation}", repairRemediations);
            newText = newText.replace("${vulnSeverity}", vulnSeverities);

            return newText;
        };

        // Replace vulnerability variables in all paragraphs
        for (XWPFParagraph paragraph : document.getParagraphs()) {
            replaceVariablesInParagraph(paragraph, vulnReplaceFunction);
        }

        // Replace vulnerability variables in all tables
        for (XWPFTable table : document.getTables()) {
            replaceVariablesInTable(table, vulnReplaceFunction);
        }
    }

    /**
     * Replace variables in a paragraph at the run level, preserving styles
     */
    private void replaceVariablesInParagraph(XWPFParagraph paragraph,
            BiFunction<XWPFRun, String, String> replaceFunction) {
        // Step 1: Combine all runs to get the complete text
        StringBuilder combinedText = new StringBuilder();
        List<XWPFRun> runs = new ArrayList<>(paragraph.getRuns());

        for (XWPFRun run : runs) {
            String text = run.getText(0);
            if (text != null) {
                combinedText.append(text);
            }
        }

        String originalCombinedText = combinedText.toString();

        // Step 2: Apply replacement function to the complete text
        if (!originalCombinedText.isEmpty()) {
            // Get the first run to use as reference for styling
            XWPFRun originalReferenceRun = runs.isEmpty() ? null : runs.get(0);
            String newCombinedText = replaceFunction.apply(originalReferenceRun, originalCombinedText);

            if (newCombinedText != null && !newCombinedText.equals(originalCombinedText)) {
                // Create a new reference run before removing original runs
                XWPFRun referenceRun = null;
                if (originalReferenceRun != null) {
                    // Create a temporary run to preserve styles
                    referenceRun = paragraph.createRun();
                    copyRunStyle(originalReferenceRun, referenceRun);
                    // Remove the temporary run immediately
                    paragraph.removeRun(paragraph.getRuns().size() - 1);
                }

                // Step 3: Clear all existing runs
                for (int i = runs.size() - 1; i >= 0; i--) {
                    paragraph.removeRun(i);
                }

                // Step 4: Apply text with proper styling based on content, handling images if
                // present
                processTextWithImages(paragraph, newCombinedText, referenceRun);

                // Set heading 3 style if the text contains vulnerability name
                if (originalCombinedText.contains("${vulnName}")) {
                    // Set heading 3 format using the style ID 4 from the template
                    try {
                        // Set paragraph style to styleId="4" which is the actual Heading 3 style
                        paragraph.setStyle("4");
                    } catch (Exception e) {
                        logger.warn("Failed to set heading 3 format: {}", e.getMessage());
                    }
                }
            }
        }
    }

    /**
     * Replace global variables (projectName, systemVersion, startTime, endTime) in
     * a paragraph without special styling
     */
    private void replaceGlobalVariablesInParagraph(XWPFParagraph paragraph,
            BiFunction<XWPFRun, String, String> replaceFunction) {
        List<XWPFRun> runs = new ArrayList<>(paragraph.getRuns());

        // Step 1: Process for variables that might be split across multiple runs
        int i = 0;
        while (i < runs.size()) {
            XWPFRun currentRun = runs.get(i);
            String currentText = currentRun.getText(0);

            if (currentText == null || !currentText.contains("$")) {
                i++;
                continue;
            }

            // Found a potential variable start, check subsequent runs for complete variable
            StringBuilder combinedText = new StringBuilder(currentText);
            List<XWPFRun> involvedRuns = new ArrayList<>();
            involvedRuns.add(currentRun);

            boolean foundCompleteVariable = false;
            int j = i + 1;

            // Look ahead to find the complete variable
            while (j < runs.size() && !foundCompleteVariable) {
                XWPFRun nextRun = runs.get(j);
                String nextText = nextRun.getText(0);

                if (nextText == null) {
                    j++;
                    continue;
                }

                combinedText.append(nextText);
                involvedRuns.add(nextRun);

                // Check if we have a complete variable
                if (nextText.contains("}")) {
                    foundCompleteVariable = true;
                }

                j++;
            }

            // If we found a complete variable, process it
            if (foundCompleteVariable) {
                String originalText = combinedText.toString();
                String replacedText = replaceFunction.apply(currentRun, originalText);

                if (replacedText != null && !replacedText.equals(originalText)) {
                    // Replace the text in the first run with the replaced text
                    currentRun.setText(replacedText, 0);

                    // Remove the subsequent runs that were part of the variable
                    for (int k = 1; k < involvedRuns.size(); k++) {
                        XWPFRun runToRemove = involvedRuns.get(k);
                        int indexToRemove = runs.indexOf(runToRemove);
                        if (indexToRemove != -1) {
                            paragraph.removeRun(indexToRemove);
                            runs.remove(indexToRemove);
                        }
                    }

                    // Restart from current index since we modified the runs list
                    i = 0;
                    continue;
                }
            }

            i++;
        }

        // Step 2: Process each run individually for variables that are not split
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

    /**
     * Replace global variables in a table
     */
    private void replaceGlobalVariablesInTable(XWPFTable table, BiFunction<XWPFRun, String, String> replaceFunction) {
        for (XWPFTableRow row : table.getRows()) {
            for (XWPFTableCell cell : row.getTableCells()) {
                for (XWPFParagraph paragraph : cell.getParagraphs()) {
                    replaceGlobalVariablesInParagraph(paragraph, replaceFunction);
                }
            }
        }
    }

    /**
     * Format date to Chinese year and month format (e.g., "二零二五年十二月")
     */
    private String formatDateToChineseYearMonth(Date date) {
        SimpleDateFormat yyyyMMFormat = new SimpleDateFormat("yyyyMM");
        String dateStr = yyyyMMFormat.format(date);

        // Extract year and month
        String yearStr = dateStr.substring(0, 4);
        String monthStr = dateStr.substring(4, 6);

        // Convert year to Chinese
        StringBuilder chineseYear = new StringBuilder();
        for (char c : yearStr.toCharArray()) {
            chineseYear.append(digitToChinese(c));
        }

        // Convert month to Chinese
        String chineseMonth;
        if (monthStr.equals("01")) {
            chineseMonth = "一";
        } else if (monthStr.equals("02")) {
            chineseMonth = "二";
        } else if (monthStr.equals("03")) {
            chineseMonth = "三";
        } else if (monthStr.equals("04")) {
            chineseMonth = "四";
        } else if (monthStr.equals("05")) {
            chineseMonth = "五";
        } else if (monthStr.equals("06")) {
            chineseMonth = "六";
        } else if (monthStr.equals("07")) {
            chineseMonth = "七";
        } else if (monthStr.equals("08")) {
            chineseMonth = "八";
        } else if (monthStr.equals("09")) {
            chineseMonth = "九";
        } else if (monthStr.equals("10")) {
            chineseMonth = "十";
        } else if (monthStr.equals("11")) {
            chineseMonth = "十一";
        } else if (monthStr.equals("12")) {
            chineseMonth = "十二";
        } else {
            chineseMonth = "";
        }

        return chineseYear + "年" + chineseMonth + "月";
    }

    /**
     * Convert a single digit to Chinese character
     */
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

    /**
     * Replace variables in a table, processing each cell's paragraphs
     */
    private void replaceVariablesInTable(XWPFTable table, BiFunction<XWPFRun, String, String> replaceFunction) {
        for (XWPFTableRow row : table.getRows()) {
            for (XWPFTableCell cell : row.getTableCells()) {
                for (XWPFParagraph paragraph : cell.getParagraphs()) {
                    replaceVariablesInParagraph(paragraph, replaceFunction);
                }
            }
        }
    }

    /**
     * Apply styled text to a paragraph, handling bold and underline for specific
     * text segments
     */
    private void applyStyledText(XWPFParagraph paragraph, String text, XWPFRun referenceRun) {
        // Define the sections that need special styling
        final String[] sections = { "问题描述", "修复建议", "测试过程", "风险程度" };

        // Create a copy of the text to work with
        String remainingText = text;
        int currentIndex = 0;

        while (!remainingText.isEmpty()) {
            boolean sectionFound = false;

            // Check if any section is at the beginning of remainingText
            for (String section : sections) {
                if (remainingText.startsWith(section + "：")) {
                    // Found a section, create runs for each part

                    // Create run for section name with bold and underline
                    XWPFRun sectionRun = paragraph.createRun();
                    if (referenceRun != null) {
                        copyRunStyle(referenceRun, sectionRun);
                    }
                    sectionRun.setText(section);
                    sectionRun.setBold(true);
                    sectionRun.setUnderline(UnderlinePatterns.SINGLE);

                    // Create run for colon
                    XWPFRun colonRun = paragraph.createRun();
                    if (referenceRun != null) {
                        copyRunStyle(referenceRun, colonRun);
                    }
                    colonRun.setText("：");

                    // Remove section from remaining text
                    remainingText = remainingText.substring(section.length() + 1);
                    sectionFound = true;
                    break;
                }
            }

            if (!sectionFound) {
                // No section found, find until next section or end of text
                int nextSectionIndex = Integer.MAX_VALUE;

                // Find the next occurrence of any section
                for (String section : sections) {
                    int index = remainingText.indexOf(section + "：");
                    if (index != -1 && index < nextSectionIndex) {
                        nextSectionIndex = index;
                    }
                }

                if (nextSectionIndex != Integer.MAX_VALUE) {
                    // Create run for text until next section
                    XWPFRun textRun = paragraph.createRun();
                    if (referenceRun != null) {
                        copyRunStyle(referenceRun, textRun);
                    }
                    textRun.setText(remainingText.substring(0, nextSectionIndex));

                    // Update remaining text
                    remainingText = remainingText.substring(nextSectionIndex);
                } else {
                    // Create run for remaining text
                    XWPFRun textRun = paragraph.createRun();
                    if (referenceRun != null) {
                        copyRunStyle(referenceRun, textRun);
                    }
                    textRun.setText(remainingText);

                    // Clear remaining text
                    remainingText = "";
                }
            }
        }
    }

    /**
     * Process the ${mulu} variable to add table of contents using docx TOC field
     * 
     * @param document The XWPFDocument to process
     */
    private void processTableOfContents(XWPFDocument document) {
        logger.info("Processing table of contents at ${mulu} position");

        // Debug: Log all paragraph styles to check vulnerability title styles
        List<XWPFParagraph> allParagraphs = document.getParagraphs();
        for (int i = 0; i < allParagraphs.size(); i++) {
            try {
                XWPFParagraph para = allParagraphs.get(i);
                String styleId = para.getStyleID();
                String text = para.getText();
                if (styleId != null && text != null && !text.isEmpty()) {
                    logger.debug("Paragraph {} - Style ID: {}, Text: {}", i, styleId,
                            text.length() > 50 ? text.substring(0, 50) + "..." : text);
                }
            } catch (org.apache.xmlbeans.impl.values.XmlValueDisconnectedException e) {
                logger.debug("Skipping disconnected paragraph {}", i);
            } catch (Exception e) {
                logger.debug("Error processing paragraph {}: {}", i, e.getMessage());
            }
        }

        // Create a replacement function for the ${mulu} variable
        BiFunction<XWPFRun, String, String> tocReplaceFunction = (run, runText) -> {
            if (runText == null)
                return null;

            // Check if the run contains the ${mulu} variable
            if (runText.contains("${mulu}")) {
                logger.debug("Found ${mulu} variable, replacing with empty string to prepare for TOC field");
                // Return an empty string since we'll insert the TOC field separately
                return runText.replace("${mulu}", "");
            }

            return runText;
        };

        // Process all paragraphs to find and replace the ${mulu} variable
        for (XWPFParagraph paragraph : document.getParagraphs()) {
            // Check if the paragraph contains the ${mulu} variable
            String paragraphText = paragraph.getText();
            if (paragraphText != null && paragraphText.contains("${mulu}")) {
                logger.debug("Found ${mulu} variable in paragraph");

                // Replace the variable with empty string first
                replaceVariablesInParagraph(paragraph, tocReplaceFunction);

                // Create a TOC field in the paragraph
                XWPFParagraph tocParagraph = paragraph;

                // Create TOC using docx field code
                // The field code generates a TOC with default options
                CTP ctp = tocParagraph.getCTP();

                // Add a field begin mark
                CTR fieldBeginCTR = ctp.addNewR();
                fieldBeginCTR.addNewFldChar().setFldCharType(STFldCharType.BEGIN);

                // Add the TOC field code
                CTR fieldCodeCTR = ctp.addNewR();
                CTRPr rPr = fieldCodeCTR.addNewRPr();
                rPr.addNewNoProof(); // Don't proof the field code

                CTText fieldCodeText = fieldCodeCTR.addNewT();
                // 使用从目录.docx分析得出的完整TOC字段代码
                // TOC \\o "1-3" \\h \\z \\u 表示：
                // - \\o "1-3"：显示1到3级标题
                // - \\h：显示超链接
                // - \\z：隐藏页码零
                // - \\u：使用标题样式
                // - \\t "4,1"：添加样式ID为"4"的段落作为1级条目
                fieldCodeText.setStringValue("TOC " + "\\" + "o " + "\"" + "1-3" + "\"" + " " + "\\" + "h " + "\\"
                        + "u " + "\\" + "t " + "\"" + "4,1" + "\"" + "");

                // Add a field separator
                CTR fieldSepCTR = ctp.addNewR();
                fieldSepCTR.addNewFldChar().setFldCharType(STFldCharType.SEPARATE);

                // Add the TOC placeholder text
                CTR tocTextCTR = ctp.addNewR();
                CTText tocPlaceholder = tocTextCTR.addNewT();
                tocPlaceholder.setStringValue("目录");

                // Add a field end mark
                CTR fieldEndCTR = ctp.addNewR();
                fieldEndCTR.addNewFldChar().setFldCharType(STFldCharType.END);

                logger.info("Table of contents field added at ${mulu} position");
                break; // We assume there's only one ${mulu} variable
            }
        }
    }

    /**
     * Process text with Markdown images, inserting images into the document
     * 
     * @param paragraph    The paragraph to insert text and images into
     * @param text         The text containing Markdown images
     * @param referenceRun Reference run for styling
     */
    private void processTextWithImages(XWPFParagraph paragraph, String text, XWPFRun referenceRun) {
        // If no text or no images, just use the regular applyStyledText
        if (text == null || text.isEmpty() || !text.contains("![")) {
            applyStyledText(paragraph, text, referenceRun);
            return;
        }

        java.util.regex.Matcher matcher = MARKDOWN_IMAGE_PATTERN.matcher(text);
        int lastIndex = 0;

        while (matcher.find()) {
            // Get the text before the image
            String textBeforeImage = text.substring(lastIndex, matcher.start());
            if (!textBeforeImage.isEmpty()) {
                // Apply styled text to the part before the image
                applyStyledText(paragraph, textBeforeImage, referenceRun);
            }

            // Get image URL from Markdown syntax
            String imageUrl = matcher.group(2);
            try {
                // Set upload folder path as system property for ImageUtils
                System.setProperty("upload.folder", this.uploadFolder);
                logger.debug("Set upload.folder system property: {}", this.uploadFolder);

                // Load image from URL
                byte[] imageBytes = ImageUtils.loadImageFromUrl(imageUrl);
                String imageExtension = ImageUtils.getImageExtension(imageUrl);

                // Create run for image
                XWPFRun imageRun = paragraph.createRun();
                if (referenceRun != null) {
                    copyRunStyle(referenceRun, imageRun);
                }

                // Insert image with default size (width: 560px = 14.8cm, height: auto to
                // maintain aspect ratio)
                ImageUtils.insertImage(paragraph.getDocument(), imageRun, imageBytes, imageExtension, 560, -1);

                // Add a newline after the image for better spacing
                XWPFRun newlineRun = paragraph.createRun();
                newlineRun.setText("\r\n");

                logger.info("Successfully inserted image: {}", imageUrl);
            } catch (IOException e) {
                logger.error("Failed to insert image: {}", imageUrl, e);
                // If image insertion fails, just show the image URL as text
                XWPFRun errorRun = paragraph.createRun();
                if (referenceRun != null) {
                    copyRunStyle(referenceRun, errorRun);
                }
                errorRun.setText("[Image failed to load: " + imageUrl + "]");
            }

            lastIndex = matcher.end();
        }

        // Process any remaining text after the last image
        if (lastIndex < text.length()) {
            String remainingText = text.substring(lastIndex);
            applyStyledText(paragraph, remainingText, referenceRun);
        }
    }

    /**
     * Add page numbers to the document footer
     */
    private void addPageNumbers(XWPFDocument document) {
        logger.info("Adding page numbers to document");

        try {
            // Create a default footer
            XWPFFooter footer = document.createFooter(HeaderFooterType.DEFAULT);

            // Create a paragraph for the footer
            XWPFParagraph footerParagraph = footer.createParagraph();
            footerParagraph.setAlignment(ParagraphAlignment.CENTER);

            // Create a run for the page number
            XWPFRun run = footerParagraph.createRun();
            run.setText("Page ");

            // Create a PAGE field to display the current page number
            run.getCTR().addNewFldChar().setFldCharType(STFldCharType.BEGIN);
            XWPFRun pageRun = footerParagraph.createRun();
            pageRun.setText("PAGE");
            pageRun.getCTR().addNewFldChar().setFldCharType(STFldCharType.SEPARATE);
            XWPFRun blankRun = footerParagraph.createRun();
            blankRun.setText("1"); // Placeholder for page number
            blankRun.getCTR().addNewFldChar().setFldCharType(STFldCharType.END);

            logger.info("Page numbers added successfully");
        } catch (Exception e) {
            logger.error("Failed to add page numbers: {}", e.getMessage(), e);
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

}
