package com.audit.passwordaudit.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Entity
@EntityListeners(AuditingEntityListener.class)
@Table(name = "password_audit_results")
public class PasswordAuditResult {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "task_id", nullable = false)
    private Long taskId;

    @Column(name = "row_no")
    private Integer rowNo;

    @Column(name = "account")
    private String account;

    @Column(name = "target_value", nullable = false, length = 1024)
    private String targetValue;

    @Column(name = "salt_value", length = 512)
    private String salt;

    @Column(name = "salt_mode")
    private String saltMode;

    @Column(name = "plaintext", columnDefinition = "TEXT")
    private String plaintext;

    @Column(name = "plaintext_masked")
    private String plaintextMasked;

    @Column(name = "message", length = 512)
    private String message;

    @Column(name = "original_row_json", columnDefinition = "TEXT")
    private String originalRowJson;

    @CreatedDate
    @Column(name = "created_at", nullable = false, updatable = false)
    private Date createdAt = new Date();
}
