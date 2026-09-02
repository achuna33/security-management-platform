package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.repository.SkillEngineConfigRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * 共享模型配置启动迁移（§8.3 定稿）：幂等、带版本标记与多实例互斥、失败不阻断启动。
 * <ul>
 *   <li>A. 共享键补齐：ENC 缺失且 Dify 明文存在时加密补齐；providerId/协议/端点（含 §6.1 默认与 §6.2 分流）
 *       /模型键按「仅补缺」写入，已有非空不覆盖；</li>
 *   <li>B. skill_model_source 存量保护：已有行且 skill_endpoint/skill_model 非空 → DEDICATED（升级行为不变）。</li>
 * </ul>
 * 互斥：以迁移状态键的条件更新实现（RUNNING 且 startedAt 未超时视为他实例持有，跳过）。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class SkillEngineMigrationRunner implements ApplicationRunner {

    private static final long STALE_RUNNING_MS = 5 * 60 * 1000L;

    private final SharedModelConfigStore store;
    private final SkillEngineConfigRepository skillEngineConfigRepository;

    @Override
    public void run(ApplicationArguments args) {
        try {
            if (!acquireMigrationLock()) {
                log.info("共享模型配置迁移：其它实例持有锁或已完成，跳过");
                return;
            }
            store.migrateSharedKeys();
            protectDedicatedExistingRows();
            markMigrationFinished();
            log.info("共享模型配置迁移完成（幂等）");
        } catch (Exception e) {
            // 失败只记日志不阻断启动；运行期靠 ready/快速失败暴露，可重跑
            log.warn("共享模型配置迁移失败（不影响启动，下次重试）: {}", e.getMessage());
            markMigrationFailed(e.getMessage());
        }
    }

    /** 条件获取迁移锁：状态键为空/成功/超时 RUNNING 时抢锁写 RUNNING；新鲜 RUNNING 视为他实例持有。 */
    private boolean acquireMigrationLock() {
        String state = store.readMigrationState();
        if (StringUtils.hasText(state)) {
            try {
                JSONObject json = JSONObject.parseObject(state);
                String status = json.getString("status");
                long startedAt = json.getLongValue("startedAt");
                if ("RUNNING".equals(status)
                        && System.currentTimeMillis() - startedAt < STALE_RUNNING_MS) {
                    return false;
                }
                if ("SUCCESS".equals(status)) {
                    return false;
                }
            } catch (Exception ignored) {
                // 状态损坏则视为可抢锁
            }
        }
        JSONObject running = new JSONObject();
        running.put("status", "RUNNING");
        running.put("startedAt", System.currentTimeMillis());
        store.writeMigrationState(running.toJSONString());
        return true;
    }

    /** §8.3.B：已有独立直连配置的行强制 DEDICATED（保护升级前行为；空配置保持 SHARED 默认）。 */
    private void protectDedicatedExistingRows() {
        SkillEngineConfig config = skillEngineConfigRepository
                .findById(SkillEngineConfig.SINGLETON_ID).orElse(null);
        if (config == null) {
            return;
        }
        boolean hasDedicatedData = StringUtils.hasText(config.getSkillEndpoint())
                || StringUtils.hasText(config.getSkillModel());
        if (hasDedicatedData && !SkillEngineConfigService.SOURCE_DEDICATED
                .equalsIgnoreCase(config.getSkillModelSource() == null ? "" : config.getSkillModelSource())) {
            config.setSkillModelSource(SkillEngineConfigService.SOURCE_DEDICATED);
            skillEngineConfigRepository.save(config);
            log.info("存量独立引擎配置已保护为 DEDICATED（升级后行为不变）");
        }
    }

    private void markMigrationFinished() {
        JSONObject done = new JSONObject();
        done.put("status", "SUCCESS");
        done.put("startedAt", System.currentTimeMillis());
        done.put("finishedAt", System.currentTimeMillis());
        store.writeMigrationState(done.toJSONString());
    }

    private void markMigrationFailed(String error) {
        try {
            JSONObject failed = new JSONObject();
            failed.put("status", "FAILED");
            failed.put("startedAt", System.currentTimeMillis());
            failed.put("finishedAt", System.currentTimeMillis());
            failed.put("error", error != null && error.length() > 200 ? error.substring(0, 200) : error);
            store.writeMigrationState(failed.toJSONString());
        } catch (Exception ignored) {
            // 状态写入失败不放大
        }
    }
}
