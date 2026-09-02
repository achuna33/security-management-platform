package com.codeaudit.code_audit_backend.dto.git;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * 分支 Diff 汇总 DTO，包含统计信息与逐文件详情。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class GitDiffSummaryDTO {

    /** 对比的 base 分支 */
    private String baseBranch;

    /** 对比的 target 分支 */
    private String targetBranch;

    /** 变更文件总数 */
    private int changedFiles;

    /** 总新增行数 */
    private int totalAdditions;

    /** 总删除行数 */
    private int totalDeletions;

    /** 新增的文件数 */
    private int addedFiles;

    /** 修改的文件数 */
    private int modifiedFiles;

    /** 删除的文件数 */
    private int deletedFiles;

    /** 重命名的文件数 */
    private int renamedFiles;

    /** 是否因 diff 过大而被截断 */
    private boolean truncated;

    /** 逐文件 diff 详情列表 */
    private List<GitFileDiffDTO> files;
}
