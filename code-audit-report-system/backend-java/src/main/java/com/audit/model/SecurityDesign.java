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
@Table(name = "security_designs")
public class SecurityDesign {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    
    @Column(name = "first_category", length = 255)
    private String firstCategory; // 一级分类
    
    @Column(name = "second_category", length = 255)
    private String secondCategory; // 二级分类
    
    @Column(name = "name", length = 255)
    private String name; // 名称
    
    @Column(name = "requirement_description", columnDefinition = "TEXT")
    private String requirementDescription; // 需求描述
    
    @Column(name = "scenario_description", columnDefinition = "TEXT")
    private String scenarioDescription; // 场景描述
    
    @Column(name = "design_solution", columnDefinition = "TEXT")
    private String designSolution; // 设计方案
    
    @Column(name = "test_solution", columnDefinition = "TEXT")
    private String testSolution; // 测试方案
    
    @Column(name = "test_type", length = 255)
    private String testType; // 测试类型
    
    @CreatedDate
    @Column(nullable = false, updatable = false)
    private Date createdAt = new Date();
    
    @LastModifiedDate
    @Column(nullable = false)
    private Date updatedAt = new Date();
}