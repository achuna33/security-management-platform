package com.codeaudit.common.log;

import java.util.Collections;
import java.util.List;

/**
 * 日志尾读取结果。{@code message} 非空表示失败。
 */
public final class LogTail {

    private final String content;
    private final List<String> resolvedFiles;
    private final String message;

    private LogTail(String content, List<String> resolvedFiles, String message) {
        this.content = content != null ? content : "";
        this.resolvedFiles = resolvedFiles != null ? resolvedFiles : Collections.<String>emptyList();
        this.message = message;
    }

    public static LogTail ok(String content, List<String> resolvedFiles) {
        return new LogTail(content, resolvedFiles, null);
    }

    public static LogTail error(String message) {
        return new LogTail("", Collections.<String>emptyList(), message);
    }

    public String getContent() {
        return content;
    }

    public List<String> getResolvedFiles() {
        return resolvedFiles;
    }

    public String getMessage() {
        return message;
    }

    public boolean isError() {
        return message != null;
    }
}
