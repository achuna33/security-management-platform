package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class ScaSettingsUpdateDTO {

    private Boolean scanEnabled;
    private Boolean failSoft;
    private Integer maxPackages;
    private Integer jarUnpackMaxDepth;
    private Boolean includeTestScope;
    private Boolean requireResolvedVersion;
    private Boolean reachabilityEnabled;
    private Boolean syncToAiQueue;
    private Boolean vulnIntelEnabled;
    private Boolean localFirst;
    private Boolean onlineFallback;
    private Boolean syftEnabled;
    private String syftBinary;
    private Integer syftTimeoutSeconds;

    private Boolean nexusEnabled;
    private String nexusVersion;
    private String nexusBaseUrl;
    private String nexusRepository;
    private String nexusUsername;
    /** 仅写入；空字符串表示不修改已保存密码 */
    private String nexusPassword;
    private Integer nexusTimeoutSeconds;
    /** 依赖拉取：npm 代理仓库名（可选，空=不接管） */
    private String nexusNpmRepository;
    /** 依赖拉取：Go 代理仓库名（可选，空=不接管） */
    private String nexusGoRepository;
    /** 依赖拉取：Composer 代理仓库名（可选，空=不接管） */
    private String nexusComposerRepository;
}
