package com.codeaudit.code_audit_backend.dto.git;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Git 提交记录 DTO（用于文件历史列表）。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class GitCommitDTO {

    /** 完整 commit hash */
    private String hash;

    /** 短 hash（7位） */
    private String shortHash;

    /** 提交作者姓名 */
    private String authorName;

    /** 提交作者邮箱 */
    private String authorEmail;

    /** 提交时间（ISO-8601） */
    private String date;

    /** 提交信息（完整） */
    private String message;

    /** 提交信息的首行摘要 */
    private String subject;

    /** 变更类型：A（新增）、M（修改）、D（删除）、R（重命名） */
    private String changeType;
}
