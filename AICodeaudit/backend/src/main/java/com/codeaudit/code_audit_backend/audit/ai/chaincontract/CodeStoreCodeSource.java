package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import com.codeaudit.code_audit_backend.analysis.chain.evidence.EdgeEvidenceVerifier;
import com.codeaudit.code_audit_backend.entity.CodeStoreSourceFile;
import com.codeaudit.code_audit_backend.audit.ai.codestore.ContentBlobStoreFactory;
import com.codeaudit.code_audit_backend.entity.CodeStoreImportState;
import com.codeaudit.code_audit_backend.repository.CodeStoreSourceFileRepository;
import com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.List;

/**
 * S4/TODO-072 生产 CodeSource——把 codestore（SupplementSourceRouter 的底层：
 * CodeStoreSourceFile + BlobStore）适配为 {@link EdgeEvidenceVerifier.CodeSource}，
 * 使 EdgeProposalIntakeService 能对文件类证据做 re-grep 复验。
 * <p>
 * 不走 SupplementSourceRouter 的 session 包装（那是补码场景的 per-scan 会话语义），
 * 直接查 CodeStoreSourceFile 表——fileUuid 来自 ProjectConfig（上传制品标识，
 * 与 CodeStoreImportState.fileUuid 对齐），跨审计批可用。
 * store 未就绪/项目未导入时 linesOf 返回 null（→ FILE_NOT_FOUND 诚实拒绝）。
 */
@Slf4j
@Component
public class CodeStoreCodeSource implements EdgeEvidenceVerifier.CodeSource {

    private final CodeStoreSourceFileRepository sourceFileRepository;
    private final CodeStoreImportStateRepository importStateRepository;
    private final ContentBlobStoreFactory blobStoreFactory;
    private final boolean enabled;

    public CodeStoreCodeSource(
            @Autowired(required = false) CodeStoreSourceFileRepository sourceFileRepository,
            @Autowired(required = false) CodeStoreImportStateRepository importStateRepository,
            @Autowired(required = false) ContentBlobStoreFactory blobStoreFactory,
            @Value("${ai.audit.codestore-source-enabled:true}") boolean enabled) {
        this.sourceFileRepository = sourceFileRepository;
        this.importStateRepository = importStateRepository;
        this.blobStoreFactory = blobStoreFactory;
        this.enabled = enabled;
    }

    /**
     * @param file 仓库相对路径（EdgeProposal.evidenceFile）
     * @return 文件行列表；store 未就绪 / 文件不存在 / blob 读取失败 → null
     */
    @Override
    public List<String> linesOf(String file) {
        if (!enabled || sourceFileRepository == null || blobStoreFactory == null
                || !StringUtils.hasText(file)) {
            return null;
        }
        // fileUuid 上下文由 submit 时通过 ThreadLocal 或参数传递——v1 从调用链取
        // 此处通过 CodeStoreContextLookup 拿当前项目的 fileUuid
        String fileUuid = CodeStoreContextLookup.currentFileUuid();
        Long projectId = CodeStoreContextLookup.currentProjectId();
        if (projectId == null || !StringUtils.hasText(fileUuid)) {
            return null;
        }
        try {
            String normalized = normalizePath(file.trim());
            CodeStoreSourceFile row = sourceFileRepository
                    .findByProjectIdAndFileUuidAndPath(projectId, fileUuid, normalized)
                    .orElse(null);
            if (row == null || !StringUtils.hasText(row.getContentKey())) {
                return null;
            }
            String content = blobStoreFactory.active().getText(projectId, row.getContentKey());
            if (content == null || content.isEmpty()) {
                return null;
            }
            return Arrays.asList(content.split("\n", -1));
        } catch (Exception e) {
            log.warn("CodeSource 文件读取失败（诚实拒绝）file={}: {}", file, e.getMessage());
            return null;
        }
    }

    private static String normalizePath(String path) {
        String p = path.replace('\\', '/');
        while (p.startsWith("./")) {
            p = p.substring(2);
        }
        while (p.startsWith("/")) {
            p = p.substring(1);
        }
        while (p.endsWith("/")) {
            p = p.substring(0, p.length() - 1);
        }
        return p.trim();
    }
}
