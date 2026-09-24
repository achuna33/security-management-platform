package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

/**
 * S4/TODO-072：CodeSource 上下文——以 ThreadLocal 传递当前审计批的 projectId + fileUuid
 * （ProjectConfig 的上传制品标识），使 CodeStoreCodeSource.linesOf 无需方法参数即可定位文件。
 * <p>
 * 编排器在 submitEdgeProposals 前设置，finally 中清除——线程池安全。
 */
public final class CodeStoreContextLookup {

    private static final ThreadLocal<Long> PROJECT_ID = new ThreadLocal<Long>();
    private static final ThreadLocal<String> FILE_UUID = new ThreadLocal<String>();

    private CodeStoreContextLookup() {
    }

    public static void set(Long projectId, String fileUuid) {
        PROJECT_ID.set(projectId);
        FILE_UUID.set(fileUuid);
    }

    public static Long currentProjectId() {
        return PROJECT_ID.get();
    }

    public static String currentFileUuid() {
        return FILE_UUID.get();
    }

    public static void clear() {
        PROJECT_ID.remove();
        FILE_UUID.remove();
    }
}
