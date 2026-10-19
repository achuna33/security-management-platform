package com.codeaudit.code_audit_backend.entity;

import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.Data;

import javax.persistence.*;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "credentials")
public class Credential {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 255)
    private String purpose;

    @Column(nullable = false, length = 32)
    private String kind;

    @Column(length = 255)
    private String username;

    /** 允许客户端写入（创建/更新），但任何 HTTP 响应都不回显。 */
    @JsonProperty(access = JsonProperty.Access.WRITE_ONLY)
    @Column(length = 1024)
    private String password;

    /** 允许客户端写入（创建/更新），但任何 HTTP 响应都不回显。 */
    @JsonProperty(access = JsonProperty.Access.WRITE_ONLY)
    @Column(name = "access_key", columnDefinition = "TEXT")
    private String accessKey;

    @Column(name = "default_repository_url", length = 1024)
    private String defaultRepositoryUrl;

    @Column(name = "create_time", nullable = false, updatable = false)
    private LocalDateTime createTime = LocalDateTime.now();

    @Column(name = "update_time", nullable = false)
    private LocalDateTime updateTime = LocalDateTime.now();

    @PreUpdate
    protected void onUpdate() {
        updateTime = LocalDateTime.now();
    }
}
