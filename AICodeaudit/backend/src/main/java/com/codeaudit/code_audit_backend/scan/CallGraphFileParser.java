package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.neo4j.service.CallGraphFilePayload;

/**
 * 单文件调用图解析器（内存优化阶段 2）。
 * 将原来私有的 {@code FileParseProcessor} 提升为包级公开接口，
 * 供 {@link StreamingCallGraphProcessor} 接收注入的真实解析实现。
 */
public interface CallGraphFileParser {

    /**
     * 解析单个文件，返回调用图 payload；文件为空图时返回 null。
     *
     * @param entryName 制品内相对路径（如 "com/foo/Bar.class"）
     * @param fileBytes 文件字节内容
     * @param className 全限定类名（如 "com.foo.Bar"）
     */
    CallGraphFilePayload parse(String entryName, byte[] fileBytes, String className);
}
