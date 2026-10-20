package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

/**
 * 技能检测引擎配置（单例行）：skillMode 恒为 SKILL（Dify 已拆除）+ SKILL 模式直连 Provider 参数。
 * apiKey 经 SecurityAgentSecretCipher AES-GCM 加密落库。
 */
@Data
@Entity
@Table(name = "skill_engine_config")
@EntityListeners(AuditingEntityListener.class)
public class SkillEngineConfig {

    /** 单例固定主键 */
    public static final long SINGLETON_ID = 1L;

    @Id
    private Long id;

    /** 审计执行模式：恒为 SKILL（Dify 已拆除；历史值由 AuditSkillMode.parse 宽容映射）。 */
    @Column(name = "skill_mode", nullable = false, length = 16)
    private String skillMode = "SKILL";

    /**
     * SKILL 模式模型配置来源：
     * SHARED（默认）复用「AI 模型配置」页双写的共享中性键；DEDICATED 使用本表独立直连参数。
     */
    @Column(name = "skill_model_source", nullable = false, length = 16)
    private String skillModelSource = "SHARED";

    /** SKILL 模式直连协议：OPENAI_COMPATIBLE / DASHSCOPE / ANTHROPIC */
    @Column(name = "skill_protocol", length = 32)
    private String skillProtocol = "OPENAI_COMPATIBLE";

    /** Provider 端点（如 https://host/v1） */
    @Column(name = "skill_endpoint", length = 512)
    private String skillEndpoint = "";

    /** Provider API Key（AES-GCM 密文） */
    @Column(name = "skill_api_key_encrypted", length = 2048)
    private String skillApiKeyEncrypted = "";

    /** 模型名 */
    @Column(name = "skill_model", length = 128)
    private String skillModel = "";

    /** 采样温度（审计场景建议 0.1~0.7） */
    @Column(name = "skill_temperature")
    private Double skillTemperature = 0.1;

    /** max_tokens（Anthropic 必填；0=按协议默认） */
    @Column(name = "skill_max_tokens")
    private Integer skillMaxTokens = 0;

    /**
     * 历史灰度项目 ID 列表（逗号分隔）。
     * @deprecated 灰度已无意义：Dify 已拆除、全部项目恒走 SKILL。DB 列保留不 DROP，字段仅作存量数据承载。
     */
    @Deprecated
    @Column(name = "skill_gray_project_ids_csv", length = 1024)
    private String skillGrayProjectIdsCsv = "";

    /** 最近一次连通性测试结果：SUCCESS/FAILED */
    @Column(name = "test_status", length = 16)
    private String testStatus = "";

    @Column(name = "test_message", length = 1024)
    private String testMessage = "";

    @Column(name = "test_at")
    private Date testAt;

    @LastModifiedDate
    @Column(name = "update_time", nullable = false)
    private Date updateTime;
}
