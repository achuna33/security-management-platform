package com.codeaudit.code_audit_backend.model;

import lombok.Data;
import javax.persistence.*;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "scan_results")
public class ScanResult {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id; // 扫描结果ID

    @ManyToOne
    @JoinColumn(name = "project_id", nullable = false)
    private Project project; // 关联的项目

    @Column(name = "system_name", nullable = false)
    private String systemName; // 系统名称

    @Column(name = "system_version", nullable = false)
    private String systemVersion; // 系统版本

    @Column(name = "vulnerability_count", nullable = false)
    private Integer vulnerabilityCount; // 漏洞数量

    @Column(name = "vulnerability_types", columnDefinition = "TEXT")
    private String vulnerabilityTypes; // 漏洞类型

    @Column(name = "vulnerability_relations", columnDefinition = "TEXT")
    private String vulnerabilityRelations; // 漏洞关系

    @Column(name = "scan_time", nullable = false)
    private LocalDateTime scanTime = LocalDateTime.now(); // 扫描时间

    @Column(name = "scan_status", nullable = false)
    private String scanStatus = "completed"; // 扫描状态

    @Column(name = "scan_details", columnDefinition = "TEXT")
    private String scanDetails; // 扫描详情
}
