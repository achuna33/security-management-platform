package com.audit.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import javax.persistence.*;
import java.util.Date;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "requirement_design_templates")
public class RequirementDesignTemplate {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    
    private String category; // 类别
    private String subCategory; // 子类
    private String details; // 详情
    private String projectType; // 项目类型
    private String accessType; // 访问类型
    private String clientType; // 客户端类型
    private String applicationFunction; // 应用功能
    private String securityLevel; // 安全等级
    private String securityDesign; // 安全设计
    
    @CreatedDate
    private Date createdAt;
    
    @LastModifiedDate
    private Date updatedAt;
}