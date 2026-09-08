package com.codeaudit.code_audit_backend.entity;

import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

@Data
@Entity
@Table(name = "ai_chat_messages")
@EntityListeners(AuditingEntityListener.class)
public class AiChatMessage {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "session_id", nullable = false)
    private Long sessionId;

    @Column(name = "role", nullable = false, length = 20)
    private String role;

    @Column(name = "category", length = 30)
    private String category;

    @Column(name = "content", columnDefinition = "MEDIUMTEXT")
    private String content;

    @Column(name = "thinking", columnDefinition = "MEDIUMTEXT")
    private String thinking;

    @Column(name = "model_snapshot_json", columnDefinition = "MEDIUMTEXT")
    private String modelSnapshotJson;

    /** SKILL 多轮上下文元数据（§5.5：mode/contextVersion/contextHash/methodIds/checkpoint） */
    @Column(name = "context_metadata_json", columnDefinition = "MEDIUMTEXT")
    private String contextMetadataJson;

    @Column(name = "message_time", nullable = false)
    private Date messageTime;

    @CreatedDate
    @Column(name = "create_time", nullable = false, updatable = false)
    private Date createTime;
}
