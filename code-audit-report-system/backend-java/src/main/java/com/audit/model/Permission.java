package com.audit.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import javax.persistence.*;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "permissions")
public class Permission {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    
    private String name; // 权限名称
    private String code; // 权限代码
    private String path; // 菜单路径
    private String parentCode; // 父权限代码
    private Integer orderNum; // 排序号
    private String icon; // 菜单图标
}
