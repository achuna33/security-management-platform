package com.acme.mall.resource;

import java.time.LocalDateTime;

/**
 * 文件分享凭证。
 */
public class FileShareTicket {

    private Long id;
    private String ticket;
    private String fileKey;
    private Long creatorUid;
    /** 指定可打开的会员，空表示不限定 */
    private Long scopeUid;
    private LocalDateTime expireAt;
    /** 0 有效 1 已撤销 */
    private Integer revoked;
    private LocalDateTime createdAt;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getTicket() {
        return ticket;
    }

    public void setTicket(String ticket) {
        this.ticket = ticket;
    }

    public String getFileKey() {
        return fileKey;
    }

    public void setFileKey(String fileKey) {
        this.fileKey = fileKey;
    }

    public Long getCreatorUid() {
        return creatorUid;
    }

    public void setCreatorUid(Long creatorUid) {
        this.creatorUid = creatorUid;
    }

    public Long getScopeUid() {
        return scopeUid;
    }

    public void setScopeUid(Long scopeUid) {
        this.scopeUid = scopeUid;
    }

    public LocalDateTime getExpireAt() {
        return expireAt;
    }

    public void setExpireAt(LocalDateTime expireAt) {
        this.expireAt = expireAt;
    }

    public Integer getRevoked() {
        return revoked;
    }

    public void setRevoked(Integer revoked) {
        this.revoked = revoked;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }
}
