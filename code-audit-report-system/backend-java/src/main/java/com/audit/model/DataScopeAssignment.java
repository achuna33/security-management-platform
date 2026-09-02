package com.audit.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.PrePersist;
import javax.persistence.PreUpdate;
import javax.persistence.Table;
import javax.persistence.UniqueConstraint;
import java.util.Date;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "data_scope_assignments",
        uniqueConstraints = @UniqueConstraint(
                name = "uk_scope_assignment",
                columnNames = {"subject_type", "subject_code", "scope_type", "scope_value", "effect"}))
public class DataScopeAssignment {
    public static final String SUBJECT_USER = "USER";
    public static final String SUBJECT_ROLE = "ROLE";

    public static final String SCOPE_ALL = "ALL";
    public static final String SCOPE_BUSINESS_LINE = "BUSINESS_LINE";
    public static final String SCOPE_SYSTEM = "SYSTEM";
    public static final String SCOPE_OWNER = "OWNER";
    public static final String SCOPE_ASSIGNEE = "ASSIGNEE";
    public static final String SCOPE_PARTICIPANT = "PARTICIPANT";
    public static final String SCOPE_CREATED_BY = "CREATED_BY";
    public static final String SCOPE_NONE = "NONE";

    public static final String EFFECT_ALLOW = "ALLOW";
    public static final String EFFECT_DENY = "DENY";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "subject_type", nullable = false, length = 20)
    private String subjectType;

    @Column(name = "subject_code", nullable = false, length = 100)
    private String subjectCode;

    @Column(name = "scope_type", nullable = false, length = 30)
    private String scopeType;

    @Column(name = "scope_value", nullable = false, length = 255)
    private String scopeValue;

    @Column(nullable = false, length = 10)
    private String effect = EFFECT_ALLOW;

    @Column(name = "created_at", nullable = false)
    private Date createdAt;

    @Column(name = "updated_at")
    private Date updatedAt;

    @PrePersist
    public void onCreate() {
        Date now = new Date();
        if (createdAt == null) {
            createdAt = now;
        }
        updatedAt = now;
        normalize();
    }

    @PreUpdate
    public void onUpdate() {
        updatedAt = new Date();
        normalize();
    }

    private void normalize() {
        if (subjectType != null) {
            subjectType = subjectType.trim().toUpperCase();
        }
        if (subjectCode != null) {
            subjectCode = subjectCode.trim();
        }
        if (scopeType != null) {
            scopeType = scopeType.trim().toUpperCase();
        }
        scopeValue = scopeValue == null ? "" : scopeValue.trim();
        if (effect != null) {
            effect = effect.trim().toUpperCase();
        }
    }
}
