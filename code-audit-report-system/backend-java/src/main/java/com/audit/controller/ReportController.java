package com.audit.controller;

import com.audit.dto.ReportDto;
import com.audit.model.File;
import com.audit.model.Report;
import com.audit.model.User;
import com.audit.model.Vulnerability;
import com.audit.service.FileService;
import com.audit.service.ReportService;
import com.audit.service.VulnerabilityService;
import com.audit.util.ActionPermissions;
import com.audit.util.SecurityUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.Date;
import java.util.List;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/reports")
public class ReportController {
    private static final Logger logger = LoggerFactory.getLogger(ReportController.class);

    @Autowired
    private ReportService reportService;

    @Autowired
    private FileService fileService;

    @Autowired
    private VulnerabilityService vulnerabilityService;

    /**
     * 报告元数据列表（导出归档记录）。正式 DOCX 内容仍由漏洞台账即时生成。
     */
    @GetMapping
    public ResponseEntity<List<ReportDto>> getAllReports() {
        List<ReportDto> reports = reportService.getAllReports().stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
        return new ResponseEntity<>(reports, HttpStatus.OK);
    }

    @GetMapping("/{id}")
    public ResponseEntity<Object> getReportById(@PathVariable Long id) {
        return reportService.getReportById(id)
                .map(report -> new ResponseEntity<Object>(convertToDto(report), HttpStatus.OK))
                .orElse(new ResponseEntity<Object>("Report not found", HttpStatus.NOT_FOUND));
    }

    /**
     * @deprecated 报告应以导出归档为准；保留接口兼容旧客户端，建议改用 /export。
     */
    @Deprecated
    @PostMapping
    public ResponseEntity<ReportDto> createReport(@RequestBody ReportDto reportDto) {
        Report report = convertToEntity(reportDto);
        Report createdReport = reportService.createReport(report);
        return new ResponseEntity<>(convertToDto(createdReport), HttpStatus.CREATED);
    }

    @GetMapping("/export")
    @PreAuthorize(ActionPermissions.CAN_EXPORT_REPORTS)
    public ResponseEntity<byte[]> exportReport(
            @RequestParam String systemName,
            @RequestParam String systemVersion,
            @RequestParam String discoveryType) {
        return doExport(systemName, systemVersion, discoveryType, false);
    }

    @GetMapping("/retest/export")
    @PreAuthorize(ActionPermissions.CAN_EXPORT_REPORTS)
    public ResponseEntity<byte[]> exportretestReport(
            @RequestParam String systemName,
            @RequestParam String systemVersion,
            @RequestParam String discoveryType) {
        return doExport(systemName, systemVersion, discoveryType, true);
    }

    @GetMapping("/vulnerabilities/{id}/export")
    @PreAuthorize(ActionPermissions.CAN_EXPORT_REPORTS)
    public ResponseEntity<byte[]> exportVulnerabilityReport(@PathVariable Long id) {
        User user = SecurityUtils.getCurrentUser();
        vulnerabilityService.assertVulnerabilityAccessible(user, id);
        Vulnerability vulnerability = vulnerabilityService.getVulnerabilityById(id)
                .orElseThrow(() -> new IllegalStateException("Vulnerability disappeared during report export: " + id));
        return doExport(vulnerability);
    }

    private ResponseEntity<byte[]> doExport(
            String systemName, String systemVersion, String discoveryType, boolean isRetest) {
        try {
            byte[] reportContent = reportService.exportReport(systemName, systemVersion, discoveryType, isRetest);
            String fileName = systemName + systemVersion + discoveryType + (isRetest ? "复测报告.docx" : "报告.docx");

            return completeExport(reportContent, fileName, systemName, systemVersion, discoveryType, isRetest);
        } catch (IOException | ParseException e) {
            logger.error("Export report failed: {}", e.getMessage(), e);
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    private ResponseEntity<byte[]> doExport(Vulnerability vulnerability) {
        String systemName = vulnerability.getSystemName();
        String systemVersion = vulnerability.getSystemVersion();
        String discoveryType = vulnerability.getDiscoveryType();
        try {
            byte[] reportContent = reportService.exportVulnerabilityReport(vulnerability, false);
            String identifier = vulnerability.getVulnNo();
            if (identifier == null || identifier.trim().isEmpty()) {
                identifier = vulnerability.getName();
            }
            if (identifier == null || identifier.trim().isEmpty()) {
                identifier = "漏洞-" + vulnerability.getId();
            }
            String fileName = sanitizeFileName(
                    systemName + systemVersion + "-" + identifier + "-漏洞报告.docx");

            return completeExport(reportContent, fileName, systemName, systemVersion, discoveryType, false);
        } catch (IOException | ParseException e) {
            logger.error("Export vulnerability report failed for ID {}: {}",
                    vulnerability.getId(), e.getMessage(), e);
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    private ResponseEntity<byte[]> completeExport(
            byte[] reportContent,
            String fileName,
            String systemName,
            String systemVersion,
            String discoveryType,
            boolean isRetest) throws IOException {

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        User user = (User) authentication.getPrincipal();

        File saved = fileService.saveFile(fileName, reportContent, user, systemName);
        archiveExportRecord(systemName, systemVersion, discoveryType, isRetest, user, saved);

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_OCTET_STREAM);
        ContentDisposition contentDisposition = ContentDisposition.builder("attachment")
                .filename(fileName, StandardCharsets.UTF_8)
                .build();
        headers.setContentDisposition(contentDisposition);
        headers.setContentLength(reportContent.length);

        return new ResponseEntity<>(reportContent, headers, HttpStatus.OK);
    }

    private String sanitizeFileName(String fileName) {
        return fileName.replaceAll("[\\\\/:*?\"<>|\\r\\n]", "_");
    }

    private void archiveExportRecord(
            String systemName,
            String systemVersion,
            String discoveryType,
            boolean isRetest,
            User user,
            File savedFile) {
        try {
            Report report = new Report();
            report.setName(systemName + systemVersion + discoveryType + (isRetest ? "复测报告" : "报告"));
            report.setProjectName(systemName);
            report.setVersion(systemVersion);
            report.setReportType(isRetest ? "retest" : "initial");
            report.setDescription(discoveryType);
            report.setStatus("exported");
            report.setAuditor(user != null ? user.getUsername() : null);
            report.setAuditDate(new Date());
            report.setCreatedAt(new Date());
            report.setUpdatedAt(new Date());
            if (savedFile != null) {
                report.setFileUrl(savedFile.getFilePath());
            }
            reportService.createReport(report);
        } catch (Exception e) {
            logger.warn("Failed to archive export metadata (download still succeeds): {}", e.getMessage());
        }
    }

    private ReportDto convertToDto(Report report) {
        return new ReportDto(
                report.getId(),
                report.getName(),
                report.getDescription(),
                report.getProjectName(),
                report.getProjectUrl(),
                report.getAuditor(),
                report.getAuditDate(),
                report.getStatus(),
                report.getTags(),
                report.getFindings(),
                report.getSummary(),
                report.getRecommendations(),
                report.getConclusion(),
                report.getSeverity(),
                report.getReportType(),
                report.getFileUrl(),
                report.getVersion(),
                report.getClientName(),
                report.getCreatedAt(),
                report.getUpdatedAt());
    }

    private Report convertToEntity(ReportDto reportDto) {
        Report report = new Report();
        report.setId(reportDto.getId());
        report.setName(reportDto.getName());
        report.setDescription(reportDto.getDescription());
        report.setProjectName(reportDto.getProjectName());
        report.setProjectUrl(reportDto.getProjectUrl());
        report.setAuditor(reportDto.getAuditor());
        report.setAuditDate(reportDto.getAuditDate());
        report.setStatus(reportDto.getStatus());
        report.setTags(reportDto.getTags());
        report.setFindings(reportDto.getFindings());
        report.setSummary(reportDto.getSummary());
        report.setRecommendations(reportDto.getRecommendations());
        report.setConclusion(reportDto.getConclusion());
        report.setSeverity(reportDto.getSeverity());
        report.setReportType(reportDto.getReportType());
        report.setFileUrl(reportDto.getFileUrl());
        report.setVersion(reportDto.getVersion());
        report.setClientName(reportDto.getClientName());
        return report;
    }
}
