package com.audit.passwordaudit.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Entity
@EntityListeners(AuditingEntityListener.class)
@Table(name = "password_audit_tasks")
public class PasswordAuditTask {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "task_name", nullable = false)
    private String taskName;

    @Column(nullable = false)
    private String mode;

    @Column(nullable = false)
    private String algorithm;

    @Column(name = "salt_value")
    private String salt;

    @Column(name = "salt_mode", nullable = false)
    private String saltMode = "prepend";

    @Column(name = "key_hex", columnDefinition = "TEXT")
    private String keyHex;

    @Column(name = "iv_hex", length = 512)
    private String ivHex;

    @Column(name = "dictionary_name")
    private String dictionaryName;

    @Column(name = "dictionary_file_path", length = 1024)
    private String dictionaryFilePath;

    @Column(name = "target_file_path", length = 1024)
    private String targetFilePath;

    @Column(name = "target_file_name")
    private String targetFileName;

    @Column(name = "output_file_path", length = 1024)
    private String outputFilePath;

    @Column(name = "project_id")
    private Long projectId;

    @Column(name = "project_name")
    private String projectName;

    @Column(name = "system_id")
    private Long systemId;

    @Column(name = "system_name")
    private String systemName;

    @Column(name = "security_audit_task_id")
    private Long securityAuditTaskId;

    /** pending / running / completed / failed / cancelled */
    @Column(nullable = false)
    private String status = "pending";

    @Column(name = "total_count", nullable = false)
    private Long totalCount = 0L;

    @Column(name = "processed_count", nullable = false)
    private Long processedCount = 0L;

    @Column(name = "hit_count", nullable = false)
    private Long hitCount = 0L;

    @Column(name = "progress_percent", nullable = false)
    private Double progressPercent = 0D;

    @Column(name = "workers", nullable = false)
    private Integer workers = 1;

    @Column(name = "authorization_note", columnDefinition = "TEXT")
    private String authorizationNote;

    @Column(name = "error_message", columnDefinition = "TEXT")
    private String errorMessage;

    @Column(name = "created_by_id")
    private Long createdById;

    @Column(name = "created_by_name")
    private String createdByName;

    @Column(name = "started_at")
    private Date startedAt;

    @Column(name = "completed_at")
    private Date completedAt;

    @CreatedDate
    @Column(name = "created_at", nullable = false, updatable = false)
    private Date createdAt = new Date();

    @LastModifiedDate
    @Column(name = "updated_at", nullable = false)
    private Date updatedAt = new Date();
}
