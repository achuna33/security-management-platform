package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

@Data
@Entity
@Table(name = "sast_rules")
@EntityListeners(AuditingEntityListener.class)
public class SastRule {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /**
     * 规则名称
     */
    @Column(name = "rule_name", nullable = false, unique = true, length = 100)
    private String ruleName;

    /**
     * 规则描述
     */
    @Column(name = "rule_description", length = 500)
    private String ruleDescription;

    /**
     * 适用语言：java/go/php/all 等。旧规则默认 java。
     */
    @Column(name = "language", nullable = false, length = 32)
    private String language = "java";

    /**
     * 严重程度
     */
    @Column(name = "severity", nullable = false, length = 20)
    private String severity;

    /**
     * 规则类型
     */
    @Column(name = "rule_type", nullable = false, length = 50)
    private String ruleType;

    /**
     * 规则模式
     */
    @Column(name = "pattern", nullable = false, length = 2000)
    private String pattern;

    /**
     * 默认引擎用于匹配 Method.logicalId 的 Sink 正则。pattern 仅保留为旧客户端兼容字段。
     */
    @Column(name = "method_sink_pattern", length = 2000)
    private String methodSinkPattern;

    /**
     * 规则级 Source 正则，为后续统一污点判定保留明确语义。
     */
    @Column(name = "source_pattern", length = 2000)
    private String sourcePattern;

    /**
     * 规则级 Sanitizer 正则，为后续统一污点判定保留明确语义。
     */
    @Column(name = "sanitizer_pattern", length = 2000)
    private String sanitizerPattern;

    /**
     * 源码文本检测正则。该字段不会被当作 Method.logicalId Sink 执行。
     */
    @Column(name = "source_code_pattern", length = 2000)
    private String sourceCodePattern;

    /**
     * 规则语义 Schema 版本。版本 2 开始区分 Sink、Source、Sanitizer 和源码文本。
     */
    @Column(name = "rule_schema_version", nullable = false)
    private Integer ruleSchemaVersion = 1;

    /**
     * 单条规则调用链返回的原始路径数上限；为空或小于等于 0 时使用全局 scan.sast.call-chain-limit。
     */
    @Column(name = "call_chain_limit")
    private Integer callChainLimit;

    /**
     * JavaDeep 专用 source patterns，支持 JSON 数组或换行分隔文本；为空时使用默认 sourcePatterns。
     */
    @Column(name = "java_deep_source_patterns", columnDefinition = "TEXT")
    private String javaDeepSourcePatterns;

    /**
     * JavaDeep 专用 sink patterns，支持 JSON 数组或换行分隔文本；为空时回退到 pattern。
     */
    @Column(name = "java_deep_sink_patterns", columnDefinition = "TEXT")
    private String javaDeepSinkPatterns;

    /**
     * JavaDeep 专用 sanitizer patterns，支持 JSON 数组或换行分隔文本；为空时使用默认 sanitizerPatterns。
     */
    @Column(name = "java_deep_sanitizer_patterns", columnDefinition = "TEXT")
    private String javaDeepSanitizerPatterns;

    /**
     * JavaDeep 专用 options JSON，会合并进 rulePack.rules[].options。
     */
    @Column(name = "java_deep_options_json", columnDefinition = "TEXT")
    private String javaDeepOptionsJson;

    /**
     * 是否启用
     */
    @Column(name = "enabled", nullable = false)
    private boolean enabled = true;

    /**
     * 展示用瞬态字段（不落库）：内置 Go 检测器未配置 Method Sink 时实际生效的引擎默认正则，多条换行分隔。
     */
    @Transient
    private String defaultSinkPattern;

    /**
     * 创建时间
     */
    @CreatedDate
    @Column(name = "create_time", nullable = false, updatable = false)
    private Date createTime;

    /**
     * 更新时间
     */
    @LastModifiedDate
    @Column(name = "update_time", nullable = false)
    private Date updateTime;
}
