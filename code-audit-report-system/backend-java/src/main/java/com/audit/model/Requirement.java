package com.audit.model;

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
@Table(name = "requirements")
public class Requirement {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    
    private String name; // 需求名称
    
    @ManyToOne
    @JoinColumn(name = "project_id")
    private Project project; // 所属项目
    
    @ManyToOne
    @JoinColumn(name = "system_id")
    private System system; // 所属系统
    
    @Column(name = "status")
    private String status; // 需求状态：pending, approved, rejected, in_progress
    
    @ManyToOne
    @JoinColumn(name = "reviewer_id")
    private User reviewer; // 评审人
    
    @Column(name = "review_notes")
    private String reviewNotes; // 评审意见
    
    @CreatedDate
    @Column(nullable = false, updatable = false)
    private Date createdAt = new Date();
    
    @LastModifiedDate
    @Column(nullable = false)
    private Date updatedAt = new Date();
    
    @Column(name = "result")
    private String result; // 评审结果：涉及安全需求, 不涉及安全需求
}