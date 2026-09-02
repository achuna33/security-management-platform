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
@Table(name = "templates")
public class Template {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    
    private String name; // 模板名称
    private String description; // 模板描述
    @Column(columnDefinition = "TEXT")
    private String content; // 模板内容
    private String type; // 模板类型（report/import/notification）
    private Boolean isDefault; // 是否为默认模板
    private Integer versionNo; // 模板版本号
    private String status; // draft/published/archived
    
    @CreatedDate
    private Date createdAt;
    
    @LastModifiedDate
    private Date updatedAt;
}
