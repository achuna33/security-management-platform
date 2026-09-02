package com.codeaudit.code_audit_backend.dto.git;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * 仓库文件内容 DTO。
 * 文本文件直接返回 content；超过大小限制或二进制文件 isTruncated/isBinary=true。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class GitFileContentDTO {

    /** 文件相对路径 */
    private String path;

    /** 文件名称 */
    private String name;

    /** 文件内容（文本文件）；二进制或超限时为 null */
    private String content;

    /** 文件实际大小（字节） */
    private long size;

    /** 是否为二进制文件 */
    private boolean binary;

    /** 内容是否因超过大小限制而被截断 */
    private boolean truncated;

    /** 内容编码，通常为 "utf-8" */
    private String encoding;

    /** 最近一次提交 hash */
    private String lastCommitHash;

    /** 最近一次提交信息 */
    private String lastCommitMessage;

    /** 最近一次提交作者 */
    private String lastCommitAuthor;

    /** 最近一次提交时间 */
    private String lastCommitTime;
}
