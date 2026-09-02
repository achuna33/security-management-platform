package com.audit.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import javax.persistence.*;
import javax.validation.constraints.Size;
import java.util.Date;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "systems")
public class System {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    
    @Column(name = "system_name", nullable = false)
    private String systemName;
    
    @Column(name = "system_abbreviation", nullable = false)
    private String systemAbbreviation;
    
    @Column(name = "system_owner")
    private String systemOwner;

    /** 绑定的系统负责人账号；systemOwner 保留用于历史数据兼容和展示。 */
    @Column(name = "system_owner_user_id")
    private Long systemOwnerUserId;
    
    @Column(name = "business_line", nullable = false)
    private String businessLine;

    @Column(name = "business_line_id")
    private Long businessLineId;

    /** AICodeaudit SAST 系统 ID，用于跨系统映射 */
    @Column(name = "sast_system_id")
    private Long sastSystemId;
    
    @Column(name = "repository_url")
    private String repositoryUrl;
    
    @Size(max = 600, message = "测试信息长度不能超过600个字符")
    @Column(name = "test_info", length = 600)
    private String testInfo;

    /** 是否面向互联网 */
    @Column(name = "internet_facing", nullable = false)
    private Boolean internetFacing = Boolean.FALSE;
    
    @CreatedDate
    private Date createdAt;
    
    @LastModifiedDate
    private Date updatedAt;
}
