package com.audit.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * 版本统计信息类
 * 用于封装每个版本的漏洞统计数据
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class VersionStatistics {
    private String version; // 版本号
    private long totalVulnerabilities; // 总漏洞数
    private long unfixedVulnerabilities; // 未修复漏洞数
}
