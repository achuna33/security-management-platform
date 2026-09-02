package com.audit.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.EntityListeners;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Table;
import java.util.Date;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Entity
@EntityListeners(AuditingEntityListener.class)
@Table(name = "host_assets")
public class HostAsset {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 255)
    private String name;

    @Column(name = "main_ip", length = 128)
    private String mainIp;

    @Column(length = 64)
    private String env;

    @Column(name = "center_name", length = 255)
    private String centerName;

    @Column(name = "team_name", length = 255)
    private String teamName;

    @Column(name = "system_name", length = 255)
    private String systemName;

    @Column(name = "sub_system_name", length = 255)
    private String subSystemName;

    @Column(name = "system_number", length = 128)
    private String systemNumber;

    @Column(name = "development_support_personnel", length = 255)
    private String developmentSupportPersonnel;

    @Column(name = "namespace_name", length = 255)
    private String namespaceName;

    @Column(length = 255)
    private String application;

    @Column(name = "service_name", length = 255)
    private String serviceName;

    @Column(length = 255)
    private String deployment;

    @Column(name = "container_group", length = 512)
    private String containerGroup;

    @Column(length = 64)
    private String cpu;

    @Column(length = 64)
    private String memory;

    @Column(name = "image_ref", length = 1024)
    private String imageRef;

    @Column(name = "container_created_at", length = 64)
    private String containerCreatedAt;

    @CreatedDate
    @Column(name = "created_at")
    private Date createdAt;

    @LastModifiedDate
    @Column(name = "updated_at")
    private Date updatedAt;
}
