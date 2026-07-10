package com.audit.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import javax.persistence.*;

import java.util.Date;
import java.util.List;

@Entity
@Table(name = "reports")
@Data
@NoArgsConstructor
@AllArgsConstructor
public class Report {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    private String name;
    private String description;
    private String projectName;
    private String projectUrl;
    private String auditor;
    private Date auditDate;
    private String status;
    @ElementCollection
    private List<String> tags;

    @ElementCollection
    private List<String> findings;
    private String summary;
    private String recommendations;
    private String conclusion;
    private String severity;
    private String reportType;
    private String fileUrl;
    private String version;
    private String clientName;

    @CreatedDate
    private Date createdAt;

    @LastModifiedDate
    private Date updatedAt;
}