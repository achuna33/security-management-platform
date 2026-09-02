package com.codeaudit.code_audit_backend.vulnintel;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * 独立 Worker 进程入口：执行指定 runId 的同步任务后退出。
 */
@Component
@Profile("vuln-intel-worker")
@RequiredArgsConstructor
@Slf4j
public class VulnIntelWorkerRunner implements ApplicationRunner {

    private final VulnIntelSyncExecutor syncExecutor;
    private final ConfigurableApplicationContext applicationContext;

    @Override
    public void run(ApplicationArguments args) throws Exception {
        Long runId = VulnIntelWorkerMode.parseRunId(args.getSourceArgs());
        if (runId == null) {
            log.error("Worker 模式缺少参数 {}", VulnIntelWorkerMode.RUN_ID_ARG);
            System.exit(1);
            return;
        }
        log.info("Vuln intel worker starting runId={}", runId);
        int exitCode = 0;
        try {
            syncExecutor.executeRun(runId);
        } catch (Exception ex) {
            log.error("Vuln intel worker failed runId={}: {}", runId, ex.getMessage(), ex);
            exitCode = 1;
        } finally {
            applicationContext.close();
        }
        System.exit(exitCode);
    }
}
