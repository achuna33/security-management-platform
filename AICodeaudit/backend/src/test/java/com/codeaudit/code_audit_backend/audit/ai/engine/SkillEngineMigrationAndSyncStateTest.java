package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.code_audit_backend.entity.AiModelConfigSyncState;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.repository.AiModelConfigSyncStateRepository;
import com.codeaudit.code_audit_backend.repository.SkillEngineConfigRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** §8.3 启动迁移（版本锁/存量 DEDICATED 保护）与 §5.3 同步状态机。 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SkillEngineMigrationAndSyncStateTest {

    @Mock
    private SharedModelConfigStore store;

    @Mock
    private SkillEngineConfigRepository skillEngineConfigRepository;

    @Mock
    private AiModelConfigSyncStateRepository syncStateRepository;

    @Test
    void migrationLockSkipsFreshRunningAndCompleted() throws Exception {
        SkillEngineMigrationRunner runner = new SkillEngineMigrationRunner(store, skillEngineConfigRepository);

        // 状态空 → 抢锁并执行
        when(store.readMigrationState()).thenReturn("");
        runner.run(null);
        verify(store).migrateSharedKeys();

        // 已成功 → 跳过（不再迁移）
        org.mockito.Mockito.clearInvocations(store);
        when(store.readMigrationState())
                .thenReturn("{\"status\":\"SUCCESS\",\"startedAt\":1,\"finishedAt\":2}");
        runner.run(null);
        verify(store, org.mockito.Mockito.never()).migrateSharedKeys();

        // 新鲜 RUNNING（他实例持有）→ 跳过
        when(store.readMigrationState())
                .thenReturn("{\"status\":\"RUNNING\",\"startedAt\":" + System.currentTimeMillis() + "}");
        runner.run(null);
        verify(store, org.mockito.Mockito.never()).migrateSharedKeys();
    }

    @Test
    void existingDedicatedRowsProtected() throws Exception {
        SkillEngineConfig existing = new SkillEngineConfig();
        existing.setId(SkillEngineConfig.SINGLETON_ID);
        existing.setSkillMode("SKILL");
        existing.setSkillModelSource("SHARED");
        existing.setSkillEndpoint("https://host/v1");
        existing.setSkillModel("glm-4.7");
        when(skillEngineConfigRepository.findById(SkillEngineConfig.SINGLETON_ID))
                .thenReturn(Optional.of(existing));
        when(store.readMigrationState()).thenReturn("");
        new SkillEngineMigrationRunner(store, skillEngineConfigRepository).run(null);
        assertEquals("DEDICATED", existing.getSkillModelSource());
        verify(skillEngineConfigRepository).save(existing);
    }

    @Test
    void syncStateTransitionsAndVersionGuard() {
        AtomicReference<AiModelConfigSyncState> row = new AtomicReference<>();
        when(syncStateRepository.findBySyncTarget(anyString())).thenAnswer(
                inv -> Optional.ofNullable(row.get()));
        when(syncStateRepository.save(any())).thenAnswer(inv -> {
            row.set(inv.getArgument(0));
            return inv.getArgument(0);
        });
        AiModelConfigSyncStateService service = new AiModelConfigSyncStateService(syncStateRepository);

        service.markPending("1001");
        assertEquals(AiModelConfigSyncState.STATUS_PENDING, row.get().getStatus());
        service.markFailed("1001", "console unreachable");
        assertEquals(AiModelConfigSyncState.STATUS_FAILED, row.get().getStatus());
        assertNotNull(row.get().getLastError());

        // 旧版本迟到完成不覆盖更新版本：当前 v2 PENDING，v1 的 SYNCED 回写被忽略
        service.markPending("1002");
        service.markSynced("1001");
        assertEquals(AiModelConfigSyncState.STATUS_PENDING, row.get().getStatus());
        assertEquals("1002", row.get().getConfigVersion());

        // 同版本成功覆盖
        service.markSynced("1002");
        assertEquals(AiModelConfigSyncState.STATUS_SYNCED, row.get().getStatus());
        assertEquals(AiModelConfigSyncState.STATUS_SYNCED, service.currentStatus());
        assertTrue(row.get().getLastError() == null);
    }
}
