package com.codeaudit.code_audit_backend.dto;

import lombok.AllArgsConstructor;
import lombok.Data;

/** 可被指派的用户（结果体验重做）：只回 id 与用户名，不带邮箱、角色、状态等其它用户信息。 */
@Data
@AllArgsConstructor
public class AssignableUserDTO {

    private Long id;

    private String username;

    /** 显示名：用户表没有该列，当前恒为 null（前端回退显示用户名）；留字段是为了与前端契约一致 */
    private String displayName;
}
