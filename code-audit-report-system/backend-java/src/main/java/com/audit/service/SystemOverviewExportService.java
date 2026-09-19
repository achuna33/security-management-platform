package com.audit.service;

import com.audit.dto.*;
import com.audit.model.System;
import com.audit.model.Vulnerability;
import org.apache.poi.ss.usermodel.*;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;

@Service
public class SystemOverviewExportService {

    public byte[] exportOverview(SystemOverviewDto overview) throws IOException {
        try (Workbook workbook = new XSSFWorkbook()) {
            Sheet sheet = workbook.createSheet("系统安全总览");
            int rowIdx = 0;

            System system = overview.getSystem();
            SystemOverviewKpiDto kpi = overview.getKpi();

            rowIdx = writeTitle(sheet, rowIdx, system != null ? system.getSystemName() : "系统");
            rowIdx = writeSection(sheet, rowIdx, "基础信息");
            rowIdx = writeRow(sheet, rowIdx, "系统名称", system != null ? system.getSystemName() : "");
            rowIdx = writeRow(sheet, rowIdx, "子系统名称", system != null ? system.getSystemAbbreviation() : "");
            rowIdx = writeRow(sheet, rowIdx, "系统负责人", system != null ? system.getSystemOwner() : "");
            rowIdx = writeRow(sheet, rowIdx, "业务线名称", system != null ? system.getBusinessLine() : "");
            if (system != null && system.getRepositoryUrl() != null) {
                rowIdx = writeRow(sheet, rowIdx, "源码仓库地址", system.getRepositoryUrl());
            }
            if (system != null) {
                rowIdx = writeRow(sheet, rowIdx, "是否面向互联网",
                        Boolean.TRUE.equals(system.getInternetFacing()) ? "是" : "否");
            }

            rowIdx = writeSection(sheet, rowIdx, "KPI 指标");
            if (kpi != null) {
                rowIdx = writeRow(sheet, rowIdx, "活跃漏洞", String.valueOf(kpi.getActiveVulnerabilities()));
                rowIdx = writeRow(sheet, rowIdx, "逾期漏洞", String.valueOf(kpi.getOverdueVulnerabilities()));
                rowIdx = writeRow(sheet, rowIdx, "SLA 合规率", kpi.getSlaComplianceRate() + "%");
                rowIdx = writeRow(sheet, rowIdx, "待评审需求", String.valueOf(kpi.getPendingRequirements()));
                rowIdx = writeRow(sheet, rowIdx, "系统版本数", String.valueOf(kpi.getVersionCount()));
                rowIdx = writeRow(sheet, rowIdx, "最近审计", kpi.getLastAuditDate() != null ? kpi.getLastAuditDate() : "-");
            }

            rowIdx = writeSection(sheet, rowIdx, "漏洞状态分布");
            rowIdx = writeCountTable(sheet, rowIdx, overview.getVulnerabilityByStatus());

            rowIdx = writeSection(sheet, rowIdx, "活跃漏洞等级");
            rowIdx = writeCountTable(sheet, rowIdx, overview.getVulnerabilityBySeverity());

            rowIdx = writeSection(sheet, rowIdx, "近期活跃漏洞");
            rowIdx = writeVulnHeader(sheet, rowIdx);
            for (PeriodVulnerabilityItemDto v : safeList(overview.getRecentVulnerabilities())) {
                Row row = sheet.createRow(rowIdx++);
                row.createCell(0).setCellValue(nullToEmpty(v.getName()));
                row.createCell(1).setCellValue(nullToEmpty(v.getSeverity()));
                row.createCell(2).setCellValue(nullToEmpty(v.getType()));
                row.createCell(3).setCellValue(nullToEmpty(v.getDiscoveryDate()));
                row.createCell(4).setCellValue(nullToEmpty(v.getDiscoveryType()));
            }

            rowIdx = writeSection(sheet, rowIdx, "需求评审");
            rowIdx = writeReqHeader(sheet, rowIdx);
            for (PeriodRequirementItemDto r : safeList(overview.getRequirements())) {
                Row row = sheet.createRow(rowIdx++);
                row.createCell(0).setCellValue(nullToEmpty(r.getName()));
                row.createCell(1).setCellValue(nullToEmpty(r.getStatus()));
                row.createCell(2).setCellValue(nullToEmpty(r.getResult()));
                row.createCell(3).setCellValue(nullToEmpty(r.getReviewerName()));
            }

            rowIdx = writeSection(sheet, rowIdx, "版本审计");
            rowIdx = writeVersionHeader(sheet, rowIdx);
            for (SystemVersionSummaryDto v : safeList(overview.getVersions())) {
                Row row = sheet.createRow(rowIdx++);
                row.createCell(0).setCellValue(nullToEmpty(v.getVersion()));
                row.createCell(1).setCellValue(v.getTotalVulnerabilities());
                row.createCell(2).setCellValue(v.getUnfixedVulnerabilities());
                row.createCell(3).setCellValue(nullToEmpty(v.getLastDiscoveryType()));
                row.createCell(4).setCellValue(nullToEmpty(v.getLastDiscoveryDate()));
            }

            rowIdx = writeRow(sheet, rowIdx, "导出时间", new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date()));

            for (int i = 0; i < 6; i++) {
                sheet.autoSizeColumn(i);
            }

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            workbook.write(out);
            return out.toByteArray();
        }
    }

    private int writeTitle(Sheet sheet, int rowIdx, String title) {
        Row row = sheet.createRow(rowIdx++);
        Cell cell = row.createCell(0);
        cell.setCellValue(title + " — 安全态势总览");
        return rowIdx + 1;
    }

    private int writeSection(Sheet sheet, int rowIdx, String title) {
        Row row = sheet.createRow(rowIdx++);
        row.createCell(0).setCellValue(title);
        return rowIdx;
    }

    private int writeRow(Sheet sheet, int rowIdx, String label, String value) {
        Row row = sheet.createRow(rowIdx++);
        row.createCell(0).setCellValue(label);
        row.createCell(1).setCellValue(value);
        return rowIdx;
    }

    private int writeCountTable(Sheet sheet, int rowIdx, List<CountItemDto> items) {
        Row header = sheet.createRow(rowIdx++);
        header.createCell(0).setCellValue("分类");
        header.createCell(1).setCellValue("数量");
        for (CountItemDto item : safeList(items)) {
            Row row = sheet.createRow(rowIdx++);
            row.createCell(0).setCellValue(item.getLabel());
            row.createCell(1).setCellValue(item.getCount());
        }
        return rowIdx + 1;
    }

    private int writeVulnHeader(Sheet sheet, int rowIdx) {
        Row header = sheet.createRow(rowIdx++);
        header.createCell(0).setCellValue("漏洞名称");
        header.createCell(1).setCellValue("等级");
        header.createCell(2).setCellValue("类型");
        header.createCell(3).setCellValue("发现日期");
        header.createCell(4).setCellValue("发现方式");
        return rowIdx;
    }

    private int writeReqHeader(Sheet sheet, int rowIdx) {
        Row header = sheet.createRow(rowIdx++);
        header.createCell(0).setCellValue("需求名称");
        header.createCell(1).setCellValue("状态");
        header.createCell(2).setCellValue("结果");
        header.createCell(3).setCellValue("评审人");
        return rowIdx;
    }

    private int writeVersionHeader(Sheet sheet, int rowIdx) {
        Row header = sheet.createRow(rowIdx++);
        header.createCell(0).setCellValue("版本");
        header.createCell(1).setCellValue("漏洞总数");
        header.createCell(2).setCellValue("未修复");
        header.createCell(3).setCellValue("审计类型");
        header.createCell(4).setCellValue("最近审计");
        return rowIdx;
    }

    private <T> List<T> safeList(List<T> list) {
        return list != null ? list : java.util.Collections.emptyList();
    }

    private String nullToEmpty(String s) {
        return s != null ? s : "";
    }
}
