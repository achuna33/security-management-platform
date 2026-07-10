package com.audit.controller;

import com.audit.dto.ReportDto;
import com.audit.model.Report;
import com.audit.service.ReportService;
import com.audit.service.FileService;
import com.audit.model.User;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.ContentDisposition;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.text.ParseException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/reports")
public class ReportController {
    @Autowired
    private ReportService reportService;

    @Autowired
    private FileService fileService;

    // 获取所有报告
    @GetMapping
    public ResponseEntity<List<ReportDto>> getAllReports() {
        List<ReportDto> reports = reportService.getAllReports().stream()
                .map(this::convertToDto)
                .collect(Collectors.toList());
        return new ResponseEntity<>(reports, HttpStatus.OK);
    }

    // 根据ID获取报告
    @GetMapping("/{id}")
    public ResponseEntity<Object> getReportById(@PathVariable Long id) {
        return reportService.getReportById(id)
                .map(report -> new ResponseEntity<Object>(convertToDto(report), HttpStatus.OK))
                .orElse(new ResponseEntity<Object>("Report not found", HttpStatus.NOT_FOUND));
    }

    // 创建报告
    @PostMapping
    public ResponseEntity<ReportDto> createReport(@RequestBody ReportDto reportDto) {
        Report report = convertToEntity(reportDto);
        Report createdReport = reportService.createReport(report);
        return new ResponseEntity<>(convertToDto(createdReport), HttpStatus.CREATED);
    }

    @GetMapping("/export")
    public ResponseEntity<byte[]> exportReport(
            @RequestParam String systemName,
            @RequestParam String systemVersion,
            @RequestParam String discoveryType) {
        try {
            // Generate report content
            byte[] reportContent = reportService.exportReport(systemName, systemVersion, discoveryType, false);

            // Set file name according to requirements: projectName + projectVersion +
            // "代码审计报告"
            String fileName = systemName + systemVersion + discoveryType + "报告.docx";

            // Get current user
            Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
            User user = (User) authentication.getPrincipal();

            // Save file to user's personal folder (with systemName for grouping)
            fileService.saveFile(fileName, reportContent, user, systemName);

            // Set response headers
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_OCTET_STREAM);
            // Use ContentDisposition to handle Chinese filename correctly
            ContentDisposition contentDisposition = ContentDisposition.builder("attachment")
                    .filename(fileName, StandardCharsets.UTF_8)
                    .build();
            headers.setContentDisposition(contentDisposition);
            headers.setContentLength(reportContent.length);

            return new ResponseEntity<>(reportContent, headers, HttpStatus.OK);
        } catch (IOException | ParseException e) {
            e.printStackTrace();
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    // "path": "/api/reports/retest/export"
    @GetMapping("/retest/export")
    public ResponseEntity<byte[]> exportretestReport(
            @RequestParam String systemName,
            @RequestParam String systemVersion,
            @RequestParam String discoveryType) {
        try {
            // Generate report content
            byte[] reportContent = reportService.exportReport(systemName, systemVersion, discoveryType, true);

            String fileName = systemName + systemVersion + discoveryType + "复测报告.docx";

            // Get current user
            Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
            User user = (User) authentication.getPrincipal();

            // Save file to user's personal folder (with systemName for grouping)
            fileService.saveFile(fileName, reportContent, user, systemName);

            // Set response headers
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_OCTET_STREAM);
            // Use ContentDisposition to handle Chinese filename correctly
            ContentDisposition contentDisposition = ContentDisposition.builder("attachment")
                    .filename(fileName, StandardCharsets.UTF_8)
                    .build();
            headers.setContentDisposition(contentDisposition);
            headers.setContentLength(reportContent.length);

            return new ResponseEntity<>(reportContent, headers, HttpStatus.OK);
        } catch (IOException | ParseException e) {
            e.printStackTrace();
            return new ResponseEntity<>(HttpStatus.INTERNAL_SERVER_ERROR);
        }
    }

    // Convert Report entity to DTO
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

    // Convert Report DTO to entity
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