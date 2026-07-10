package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class VulnIntelSyncSettingsDTO {

    /** 忽略 macOS/Windows 系统代理，直连 OSV 源（推荐开启） */
    private boolean ignoreSystemProxy;

    /** 使用下方自定义 HTTP 代理 */
    private boolean proxyEnabled;

    private String proxyHost;

    private int proxyPort;

    private String proxyUsername;

    /** 是否已保存代理密码（不回显明文） */
    private boolean proxyPasswordConfigured;

    /** OSV 数据桶根地址 */
    private String osvBucketBase;

    /** 各生态 all.zip 下载地址 */
    private List<VulnIntelDownloadUrlDTO> downloadUrls = new ArrayList<VulnIntelDownloadUrlDTO>();
}
