package com.codeaudit.code_audit_backend.audit.ai.codestore;

/**
 * 补码内容库正文层接口(docs/supplement-code-store-design.md §4.2)。
 *
 * <p>键 = 正文 sha256(内容寻址,单键空间:方法块与文件正文共用,跨版本去重);
 * 命名空间 = projectId 前缀(跨项目不共享,换取删除简单)。
 *
 * <p>实现纪律:查询侧 getText 对任何失败(键缺失/后端不可用)一律返回 null,
 * 由 Router 回退 ProjectArchiveSession,不在交互路径抛异常;导入侧 putText 失败抛
 * {@link BlobStoreException},该条目记 FAILED。
 */
public interface ContentBlobStore {

    /** 写入正文,返回内容键(sha256);失败抛 BlobStoreException。 */
    String putText(long projectId, String text);

    /** 读取正文;键缺失/后端不可用返回 null。 */
    String getText(long projectId, String contentKey);

    /** 键是否存在(幂等导入时跳过重写);后端不可用返回 false(调用方将走 putText 全量路径)。 */
    boolean containsText(long projectId, String contentKey);

    /** 项目 purge 时整前缀删除。 */
    void deleteProject(long projectId);

    /**
     * 列出项目全部内容键(sha);mark-sweep GC 用(§13)。
     * 默认返回空列表(实现未支持时 GC 退化为 no-op)。
     */
    default java.util.List<String> listKeys(long projectId) {
        return java.util.Collections.emptyList();
    }

    /** 删除单个内容键(按 sha 定位分片);失败仅记日志(派生物可重建)。 */
    default void deleteKey(long projectId, String contentKey) {
    }

    /** 后端标识(file/object),落 code_store_import_state.blob_backend。 */
    String backend();

    /** 导入侧失败异常:不吞,由导入器决定条目级 FAILED 与整体 FAILED 策略。 */
    class BlobStoreException extends RuntimeException {
        public BlobStoreException(String message, Throwable cause) {
            super(message, cause);
        }

        public BlobStoreException(String message) {
            super(message);
        }
    }
}
