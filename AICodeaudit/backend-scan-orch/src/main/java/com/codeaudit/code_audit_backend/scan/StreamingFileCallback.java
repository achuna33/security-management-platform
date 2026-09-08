package com.codeaudit.code_audit_backend.scan;

/**
 * 流式文件处理回调（内存优化阶段 2）：每个 entry 即解即用，不累积。
 */
public interface StreamingFileCallback {

    /**
     * 处理单个文件 entry。
     *
     * @param entryName 相对路径，如 "com/foo/Bar.java" 或 "BOOT-INF/classes/com/foo/Bar.class"
     * @param bytes     文件字节数组（仅此回调持有，返回后 GC）
     * @throws Exception 处理失败时抛出，中断解压流程
     */
    void onFile(String entryName, byte[] bytes) throws Exception;

    /**
     * 所有 entry 遍历完成后回调（可选实现）。
     */
    default void onComplete() throws Exception {
    }
}
