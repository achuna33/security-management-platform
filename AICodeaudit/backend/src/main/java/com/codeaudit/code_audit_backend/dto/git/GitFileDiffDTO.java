package com.codeaudit.code_audit_backend.dto.git;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * 单个文件的 Diff 详情 DTO。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class GitFileDiffDTO {

    /** 文件路径（变更后） */
    private String path;

    /** 原路径（重命名时不为空） */
    private String oldPath;

    /** 变更类型：ADDED / MODIFIED / DELETED / RENAMED */
    private String changeType;

    /** 新增行数 */
    private int additions;

    /** 删除行数 */
    private int deletions;

    /** unified diff 文本块列表（每块包含 @@ 行号信息和上下文） */
    private List<String> hunks;
}
