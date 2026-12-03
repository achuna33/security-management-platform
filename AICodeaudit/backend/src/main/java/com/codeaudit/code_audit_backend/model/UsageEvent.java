package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.Table;
import java.time.LocalDateTime;

/**
 * 最小埋点事件（结果体验 v2 TODO-240，设计稿 §6.4）：只记类型与 id，不带漏洞内容。
 * 事件类型来自前端 UsageEventType（overview_open / group_open / row_open / detail_action /
 * batch_action / retest_conclusion_open），后端只校验格式不校验枚举——新增类型不改表。
 */
@Data
@Entity
@Table(name = "usage_events", indexes = {
        @Index(name = "idx_ue_type_created", columnList = "event_type,created_at")
})
public class UsageEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** 事件类型：^[a-z][a-z0-9_]{0,63}$（如 overview_open） */
    @Column(name = "event_type", nullable = false, length = 64)
    private String eventType;

    @Column(name = "project_id")
    private Long projectId;

    @Column(name = "task_id")
    private Long taskId;

    @Column(name = "finding_id")
    private Long findingId;

    @Column(length = 64)
    private String username;

    /** 事件附加属性（JSON；序列化超过 4096 字符时整体丢弃，只留类型） */
    @Column(name = "props_json", columnDefinition = "TEXT")
    private String propsJson;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();
}
