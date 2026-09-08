package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

@Data
@Entity
@Table(name = "ai_chat_sessions")
@EntityListeners(AuditingEntityListener.class)
public class AiChatSession {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "user_id", nullable = false, length = 120)
    private String userId;

    @Column(name = "system_id", nullable = false, columnDefinition = "BIGINT DEFAULT 0")
    private Long systemId;

    @Column(name = "project_id", nullable = false, columnDefinition = "BIGINT DEFAULT 0")
    private Long projectId;

    @Column(name = "scene", nullable = false, length = 50)
    private String scene;

    @Column(name = "provider", nullable = false, length = 50)
    private String provider;

    @Column(name = "conversation_id", length = 255)
    private String conversationId;

    @Column(name = "status", nullable = false, length = 20)
    private String status;

    @Column(name = "last_message_at")
    private Date lastMessageAt;

    @CreatedDate
    @Column(name = "create_time", nullable = false, updatable = false)
    private Date createTime;

    @LastModifiedDate
    @Column(name = "update_time", nullable = false)
    private Date updateTime;
}
