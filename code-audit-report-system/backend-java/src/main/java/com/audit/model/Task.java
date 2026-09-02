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
@Table(name = "tasks")
public class Task {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    
    // 任务编码
    private Integer code;
    
    // 任务类型
    private String type;
    
    // 任务名称
    private String name;
    
    // 父任务编码
    private Integer parentCode;
    
    // 任务描述
    private String description;
    
    // 是否有描述
    private Boolean hasDescription;
    
    // 优先级
    private Integer priority;
    
    // 开始日期
    private Long startDate;
    
    // 截止日期
    private Long dueDate;
    
    // 状态ID
    private Integer statusId;
    
    // 状态类型
    private String statusType;
    
    // 状态名称
    private String statusName;
    
    // 处理人ID
    private Integer assigneeId;
    
    // 处理人名称
    private String assigneeName;
    
    // 处理人邮箱
    private String assigneeEmail;
    
    // 创建人ID
    private Integer creatorId;
    
    // 创建人名称
    private String creatorName;
    
    // 创建人邮箱
    private String creatorEmail;
    
    // 项目ID
    private Integer projectId;
    
    // 项目名称
    private String projectName;
    
    // 项目显示名称
    private String projectDisplayName;
    
    // 创建时间
    private Long createdAt;
    
    // 更新时间
    private Long updatedAt;
    
    // 子任务数量
    private Integer childCount;
    
    // 已完成子任务数量
    private Integer childCompletedCount;
    
    // 是否有奖励
    private Boolean hasIssueReward;
    
    // 奖励金额
    private Integer issueRewardAmount;
    
    // 路径
    private String path;
    
    // 是否为补充事项
    private Boolean isComplementaryIssue;
    
    // 工作时长
    private Double workingHours;
    
    // 已记录时长
    private Double recordedHours;
    
    // 剩余时长
    private Double remainingHours;
    
    @CreatedDate
    private Date dbCreatedAt;
    
    @LastModifiedDate
    private Date dbUpdatedAt;
}