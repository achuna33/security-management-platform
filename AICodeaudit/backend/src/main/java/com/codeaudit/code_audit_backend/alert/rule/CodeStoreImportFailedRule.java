package com.codeaudit.code_audit_backend.alert.rule;

import com.codeaudit.code_audit_backend.alert.AlertSignal;
import com.codeaudit.code_audit_backend.entity.CodeStoreImportState;
import com.codeaudit.code_audit_backend.model.AlertRecord;
import com.codeaudit.code_audit_backend.repository.CodeStoreImportStateRepository;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * TODO-128 L1（R4）：内容库导入失败——`code_store_import_state` 出现 FAILED 即告警，
 * 事实性状态（非采样抖动，去抖 1 轮）；回灌 READY / 重导成功即发恢复信号 RESOLVED。
 * 背景：blob endpoint 跨环境固化（localhost vs minio）导致导入静默失败一个月无人察觉，
 * 下游补码内容库层与边提案文件复验腿全瘸（63/74 提案 FILE_NOT_FOUND）。
 */
@Component
public class CodeStoreImportFailedRule {

    private final CodeStoreImportStateRepository importStateRepository;

    public CodeStoreImportFailedRule(CodeStoreImportStateRepository importStateRepository) {
        this.importStateRepository = importStateRepository;
    }

    public List<AlertSignal> collect() {
        List<AlertSignal> signals = new ArrayList<AlertSignal>();
        for (CodeStoreImportState state : importStateRepository.findAll()) {
            boolean failed = CodeStoreImportState.STATUS_FAILED.equals(state.getStatus());
            AlertSignal signal = new AlertSignal(
                    AlertRecord.RULE_CODESTORE_IMPORT_FAILED,
                    dedupKey(state), failed, AlertRecord.SEVERITY_WARNING)
                    .dimension("projectId", state.getProjectId())
                    .dimension("fileUuid", state.getFileUuid())
                    .dimension("blobBackend", state.getBlobBackend())
                    .dimension("errorMessage", truncate(state.getErrorMessage(), 200))
                    .metric("entryCount", state.getEntryCount())
                    .summary(failed
                            ? "项目 " + state.getProjectId() + " 内容库导入失败："
                                    + truncate(state.getErrorMessage(), 120)
                                    + "（补码内容库与边提案文件复验不可用，请检查 blob 存储连通性后 reimport）"
                            : null);
            signals.add(signal);
        }
        return signals;
    }

    private static String dedupKey(CodeStoreImportState state) {
        return "codestore-import:p" + state.getProjectId();
    }

    private static String truncate(String text, int max) {
        if (text == null || text.length() <= max) {
            return text;
        }
        return text.substring(0, max) + "…";
    }
}
