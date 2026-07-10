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
@Table(name = "owasp_top10")
public class OwaspTop10 {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    
    private String category; // 漏洞类别，如A1, A2等
    private String name; // 漏洞名称
    private String description; // 漏洞描述
    private String severity; // 漏洞等级
    private String remediation; // 漏洞修复建议
    private String attackExample; // 攻击示例
    
    @CreatedDate
    private Date createdAt;
    
    @LastModifiedDate
    private Date updatedAt;
}