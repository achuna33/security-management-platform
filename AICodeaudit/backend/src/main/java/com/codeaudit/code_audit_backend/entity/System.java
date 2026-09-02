package com.codeaudit.code_audit_backend.entity;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.Data;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import javax.persistence.*;
import java.util.Date;

@Data
@Entity
@Table(name = "systems")
@EntityListeners(AuditingEntityListener.class)
public class System {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "system_name", nullable = false, length = 255)
    private String systemName;

    @Column(name = "system_short_name", nullable = false, length = 100)
    private String systemShortName;

    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "business_line_id", nullable = false)
    @JsonIgnore
    private BusinessLine businessLineEntity;

    @Column(name = "system_owner", nullable = false, length = 100)
    private String systemOwner;

    @Column(name = "repository_url", length = 500)
    private String repositoryUrl;

    @Column(name = "test_info", length = 600)
    private String testInfo;

    /** 是否面向互联网 */
    @Column(name = "internet_facing", nullable = false)
    private Boolean internetFacing = Boolean.FALSE;

    @CreatedDate
    @Column(name = "create_time", nullable = false, updatable = false)
    private Date createTime;

    @LastModifiedDate
    @Column(name = "update_time", nullable = false)
    private Date updateTime;

    @JsonProperty("businessLineId")
    public Long getBusinessLineId() {
        return businessLineEntity != null ? businessLineEntity.getId() : null;
    }

    @JsonProperty("businessLineId")
    public void setBusinessLineId(Long businessLineId) {
        if (businessLineId == null) {
            this.businessLineEntity = null;
            return;
        }
        BusinessLine ref = new BusinessLine();
        ref.setId(businessLineId);
        this.businessLineEntity = ref;
    }

    @JsonProperty("businessLine")
    public String getBusinessLine() {
        return businessLineEntity != null ? businessLineEntity.getName() : null;
    }
}
