package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.code_audit_backend.entity.AiModelConfigSyncState;
import com.codeaudit.code_audit_backend.repository.AiModelConfigSyncStateRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.Date;

/**
 * Dify 远程同步状态机（§5.3）：本地提交后先 PENDING，远程成功 → SYNCED，失败 → FAILED（可重试）；
 * 旧版本任务完成不覆盖更新版本的状态。
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class AiModelConfigSyncStateService {

    private final AiModelConfigSyncStateRepository repository;

    public void markPending(String configVersion) {
        upsert(AiModelConfigSyncState.TARGET_DIFY_PROVIDER, configVersion,
                AiModelConfigSyncState.STATUS_PENDING, null);
    }

    public void markSynced(String configVersion) {
        upsert(AiModelConfigSyncState.TARGET_DIFY_PROVIDER, configVersion,
                AiModelConfigSyncState.STATUS_SYNCED, null);
    }

    public void markFailed(String configVersion, String sanitizedError) {
        upsert(AiModelConfigSyncState.TARGET_DIFY_PROVIDER, configVersion,
                AiModelConfigSyncState.STATUS_FAILED, sanitizedError);
    }

    /** 当前状态（供 /config 预览展示；无记录返回 null，不阻塞 SKILL 直连）。 */
    public String currentStatus() {
        AiModelConfigSyncState state = repository
                .findBySyncTarget(AiModelConfigSyncState.TARGET_DIFY_PROVIDER).orElse(null);
        return state != null ? state.getStatus() : null;
    }

    private void upsert(String target, String configVersion, String status, String error) {
        AiModelConfigSyncState state = repository.findBySyncTarget(target).orElse(null);
        if (state == null) {
            state = new AiModelConfigSyncState();
            state.setSyncTarget(target);
        } else if (StringUtils.hasText(state.getConfigVersion())
                && StringUtils.hasText(configVersion)
                && !state.getConfigVersion().equals(configVersion)
                && isSameOrNewer(state.getConfigVersion(), configVersion)) {
            // 旧版本任务的迟到回写不覆盖更新版本状态（§5.3）；版本为时间戳，更新版本放行
            log.info("忽略旧版本同步状态回写 target={} stateVersion={} incomingVersion={}",
                    target, state.getConfigVersion(), configVersion);
            return;
        }
        state.setConfigVersion(configVersion);
        state.setStatus(status);
        state.setLastAttemptAt(new Date());
        if (AiModelConfigSyncState.STATUS_SYNCED.equals(status)) {
            state.setLastSuccessAt(new Date());
            state.setLastError(null);
        } else if (error != null) {
            state.setLastError(error.length() > 1000 ? error.substring(0, 1000) : error);
        }
        repository.save(state);
    }

    /** incoming 是否不晚于 current（数值版本比较；不可解析时按不等即视为旧）。 */
    private static boolean isSameOrNewer(String current, String incoming) {
        try {
            return Long.parseLong(incoming) <= Long.parseLong(current);
        } catch (Exception e) {
            return true;
        }
    }
}
