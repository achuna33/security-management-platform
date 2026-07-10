package com.codeaudit.code_audit_backend.dto.git;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * 仓库目录树条目 DTO（对应 git ls-tree 输出的单条记录）。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class GitTreeItemDTO {

    /** 文件/目录名称（不含父路径） */
    private String name;

    /** 相对于仓库根目录的完整路径 */
    private String path;

    /** 类型："blob"（文件）或 "tree"（目录） */
    private String type;

    /** 文件大小（字节），目录为 0 */
    private long size;

    /** 最近一次提交的短 hash */
    private String lastCommitHash;

    /** 最近一次提交信息 */
    private String lastCommitMessage;

    /** 最近一次提交作者 */
    private String lastCommitAuthor;

    /** 最近一次提交时间（ISO-8601） */
    private String lastCommitTime;
}
