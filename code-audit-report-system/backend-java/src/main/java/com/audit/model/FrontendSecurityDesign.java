package com.audit.model;

import com.fasterxml.jackson.annotation.JsonFormat;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.EnumType;
import javax.persistence.Enumerated;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.PrePersist;
import javax.persistence.PreUpdate;
import javax.persistence.Table;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;
import javax.validation.constraints.Size;
import java.time.LocalDate;
import java.util.Date;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "frontend_security_designs")
public class FrontendSecurityDesign {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @NotNull(message = "应用类型不能为空")
    @Enumerated(EnumType.STRING)
    @Column(name = "application_type", length = 32, nullable = false)
    private FrontendApplicationType applicationType;

    @NotBlank(message = "检查分类不能为空")
    @Size(max = 100, message = "检查分类不能超过100个字符")
    @Column(name = "category", length = 100, nullable = false)
    private String category;

    @NotBlank(message = "设计要点不能为空")
    @Size(max = 255, message = "设计要点不能超过255个字符")
    @Column(name = "design_point", length = 255, nullable = false)
    private String designPoint;

    @Column(name = "definition", columnDefinition = "TEXT")
    private String definition;

    @Column(name = "design_goal", columnDefinition = "TEXT")
    private String designGoal;

    @Column(name = "design_details", columnDefinition = "TEXT")
    private String designDetails;

    @Column(name = "implementation_steps", columnDefinition = "TEXT")
    private String implementationSteps;

    @Enumerated(EnumType.STRING)
    @Column(name = "implementation_mode", length = 32)
    private FrontendImplementationMode implementationMode;

    @JsonFormat(pattern = "yyyy-MM-dd")
    @Column(name = "guide_updated_at")
    private LocalDate guideUpdatedAt;

    @Column(name = "remarks", columnDefinition = "TEXT")
    private String remarks;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Date createdAt;

    @Column(name = "updated_at", nullable = false)
    private Date updatedAt;

    @PrePersist
    public void onCreate() {
        Date now = new Date();
        if (createdAt == null) {
            createdAt = now;
        }
        updatedAt = now;
    }

    @PreUpdate
    public void onUpdate() {
        updatedAt = new Date();
    }
}
