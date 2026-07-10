package com.audit.model;

import com.vladmihalcea.hibernate.type.json.JsonType;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.Type;
import org.hibernate.annotations.TypeDef;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;
import java.util.List;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Entity
@EntityListeners(AuditingEntityListener.class)
@Table(name = "security_audit_tasks")
@TypeDef(name = "json", typeClass = JsonType.class)
public class SecurityAuditTask {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "requirement_id", nullable = false, unique = true)
    private Long requirementId;

    @Column(name = "requirement_name")
    private String requirementName;

    @Column(name = "project_id")
    private Long projectId;

    @Column(name = "project_name")
    private String projectName;

    @Column(name = "system_id")
    private Long systemId;

    @Column(name = "system_name")
    private String systemName;

    @Column(nullable = false)
    private String title;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Type(type = "json")
    @Column(name = "selected_design_ids", columnDefinition = "JSON")
    private List<Long> selectedDesignIds;

    @Column(name = "selected_design_names", columnDefinition = "TEXT")
    private String selectedDesignNames;

    /** pending / in_progress / completed / cancelled */
    @Column(nullable = false)
    private String status = "pending";

    @Column(name = "assignee_id")
    private Long assigneeId;

    @Column(name = "assignee_name")
    private String assigneeName;

    @Column(name = "created_by_id")
    private Long createdById;

    @Column(name = "created_by_name")
    private String createdByName;

    @Column(name = "result_notes", columnDefinition = "TEXT")
    private String resultNotes;

    @CreatedDate
    @Column(name = "created_at", nullable = false, updatable = false)
    private Date createdAt = new Date();

    @LastModifiedDate
    @Column(name = "updated_at", nullable = false)
    private Date updatedAt = new Date();
}
