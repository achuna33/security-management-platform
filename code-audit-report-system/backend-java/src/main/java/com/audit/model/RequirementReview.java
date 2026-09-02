package com.audit.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import com.vladmihalcea.hibernate.type.json.JsonType;
import org.hibernate.annotations.Type;
import org.hibernate.annotations.TypeDef;
import javax.persistence.*;
import java.util.Date;
import java.util.List;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "requirement_reviews")
@TypeDef(name = "json", typeClass = JsonType.class)
public class RequirementReview {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    
    @Column(nullable = false, unique = true)
    private Long requirementId; // 需求ID，每个需求只能有一条评审记录
    
    @ManyToOne(optional = true)
    @JoinColumn(name = "project_id")
    private Project project; // 关联的项目
    
    @ManyToOne(optional = true)
    @JoinColumn(name = "system_id")
    private System system; // 关联的系统
    
    @Type(type = "json")
    @Column(columnDefinition = "JSON")
    private List<Integer> selectedItems; // 勾选的评审项ID列表
    
    @Type(type = "json")
    @Column(columnDefinition = "JSON")
    private List<String> selectedSubcategories; // 勾选的子类别
    
    @Column(name = "review_status")
    private String reviewStatus; // 评审状态：in_progress, completed
    
    @Column(columnDefinition = "TEXT")
    private String reviewComments; // 评审意见/结论
    
    @CreatedDate
    private Date createdAt;
    
    @LastModifiedDate
    private Date updatedAt;
}