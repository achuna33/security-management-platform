package com.codeaudit.code_audit_backend.audit.taint;

import lombok.Builder;
import lombok.Data;

/**
 * 代码位置
 * 表示代码中的位置信息
 */
@Data
@Builder
public class CodeLocation {
    /**
     * 文件名
     */
    private String fileName;

    /**
     * 行号
     */
    private int line;

    /**
     * 列号
     */
    private int column;

    /**
     * 方法名
     */
    private String methodName;

    /**
     * 类名
     */
    private String className;

    /**
     * 获取完整位置描述
     * @return 位置描述
     */
    public String getFullLocation() {
        return String.format("%s.%s:%d:%d", className, methodName, line, column);
    }
}
