package com.codeaudit.code_audit_backend.vulnintel;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.component.EcosystemNormalizer;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;
import org.springframework.web.multipart.MultipartFile;

import javax.annotation.PostConstruct;
import javax.annotation.PreDestroy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

@Service
@RequiredArgsConstructor
@Slf4j
public class VulnIntelSyncService {

    public static final String TRIGGER_MANUAL = "manual";
    public static final String TRIGGER_SCHEDULED = "scheduled";

    private static final int STALE_RUNNING_HOURS = 6;
    /** 孤儿清理节流：状态轮询每 3s 一次，清理动作无需随之全频执行。 */
    private static final long STALE_RECONCILE_INTERVAL_MS = 5 * 60 * 1000L;

    private final VulnIntelSyncRunRepository syncRunRepository;
    private final VulnIntelSyncExecutor syncExecutor;
    private final VulnIntelWorkerProcessSpawner workerSpawner;

    @Value("${vuln.intel.sync.ecosystems:Maven,npm}")
    private String syncEcosystemsConfig;

    @Value("${spring.profiles.active:}")
    private String activeProfiles;

    private final ExecutorService syncExecutorPool = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "vuln-intel-sync");
        t.setDaemon(true);
        return t;
    });

    private final AtomicBoolean taskRunning = new AtomicBoolean(false);

    private volatile long lastStaleReconcileAtMillis = 0L;

    @PostConstruct
    public void recoverOrphanedRunningJobsOnStartup() {
        if (isWorkerProfile()) {
            return;
        }
        markOrphanedRunningJobs("服务重启导致任务中断，请重新发起同步");
    }

    @PreDestroy
    public void shutdown() {
        if (isWorkerProfile()) {
            return;
        }
        markOrphanedRunningJobs("服务关闭导致任务中断");
        syncExecutorPool.shutdownNow();
    }

    public boolean isSyncing() {
        reconcileStaleRunningJobs();
        if (isWorkerProfile()) {
            return false;
        }
        return syncRunRepository.findFirstByStatusOrderByStartedAtDesc("running").isPresent();
    }

    public VulnIntelSyncRun startSyncAsync(String ecosystem) {
        return startSyncAsync(ecosystem, false, TRIGGER_MANUAL);
    }

    public VulnIntelSyncRun startSyncAsync(String ecosystem, boolean forceFullDownload) {
        return startSyncAsync(ecosystem, forceFullDownload, TRIGGER_MANUAL);
    }

    public VulnIntelSyncRun startSyncAsync(String ecosystem, boolean forceFullDownload, String triggerSource) {
        final String trigger = StringUtils.hasText(triggerSource) ? triggerSource : TRIGGER_MANUAL;
        VulnIntelSyncRun run = createPendingRun("sync", "all", trigger, forceFullDownload, null);
        return dispatchRun(run);
    }

    public VulnIntelSyncRun startImportAsync(MultipartFile file, String ecosystem, boolean replaceExisting) {
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("请上传 OSV all.zip 文件");
        }
        String original = file.getOriginalFilename();
        if (original != null && !original.toLowerCase().endsWith(".zip")) {
            throw new IllegalArgumentException("仅支持 .zip 格式的 OSV 离线包");
        }
        final String eco = normalizeEcosystem(ecosystem);
        Path tempFile;
        try {
            tempFile = Files.createTempFile("vuln-intel-import-", ".zip");
            file.transferTo(tempFile.toFile());
        } catch (Exception ex) {
            throw new IllegalStateException("保存上传文件失败: " + ex.getMessage(), ex);
        }
        final String importPath = tempFile.toAbsolutePath().toString();
        VulnIntelSyncRun run = createPendingRun("import", eco, TRIGGER_MANUAL, replaceExisting, importPath);
        return dispatchRun(run);
    }

    public VulnIntelSyncRun startBatchImportAsync(
            List<MultipartFile> files, List<String> ecosystems, boolean replaceExisting) {
        if (files == null || files.isEmpty()) {
            throw new IllegalArgumentException("请上传至少一个 OSV all.zip 文件");
        }
        if (ecosystems == null || ecosystems.size() != files.size()) {
            throw new IllegalArgumentException("文件数量与生态数量不匹配");
        }
        VulnIntelImportManifest manifest = new VulnIntelImportManifest();
        manifest.setReplaceExisting(replaceExisting);
        List<String> tempPaths = new ArrayList<String>();
        try {
            for (int i = 0; i < files.size(); i++) {
                MultipartFile file = files.get(i);
                if (file == null || file.isEmpty()) {
                    throw new IllegalArgumentException("第 " + (i + 1) + " 个文件为空");
                }
                String original = file.getOriginalFilename();
                if (original != null && !original.toLowerCase().endsWith(".zip")) {
                    throw new IllegalArgumentException("仅支持 .zip 格式: " + original);
                }
                String eco = normalizeEcosystem(ecosystems.get(i));
                Path tempFile = Files.createTempFile("vuln-intel-import-" + eco + "-", ".zip");
                file.transferTo(tempFile.toFile());
                tempPaths.add(tempFile.toAbsolutePath().toString());
                VulnIntelImportManifest.Item item = new VulnIntelImportManifest.Item();
                item.setEcosystem(eco);
                item.setFilePath(tempFile.toAbsolutePath().toString());
                manifest.getItems().add(item);
            }
            Path manifestFile = Files.createTempFile("vuln-intel-import-manifest-", ".json");
            Files.write(manifestFile, JSON.toJSONBytes(manifest));
            VulnIntelSyncRun run = createPendingRun(
                    "import_batch", "all", TRIGGER_MANUAL, replaceExisting, manifestFile.toAbsolutePath().toString());
            return dispatchRun(run);
        } catch (IllegalArgumentException ex) {
            deleteTempFiles(tempPaths);
            throw ex;
        } catch (Exception ex) {
            deleteTempFiles(tempPaths);
            throw new IllegalStateException("保存批量上传文件失败: " + ex.getMessage(), ex);
        }
    }

    private void deleteTempFiles(List<String> paths) {
        if (paths == null) {
            return;
        }
        for (String path : paths) {
            if (path == null || path.trim().isEmpty()) {
                continue;
            }
            try {
                Files.deleteIfExists(java.nio.file.Paths.get(path));
            } catch (Exception ignore) {
                // best effort
            }
        }
    }

    public VulnIntelSyncRun startNvdEnrichAsync() {
        VulnIntelSyncRun run = createPendingRun("nvd_enrich", "all", TRIGGER_MANUAL, false, null);
        return dispatchRun(run);
    }

    private VulnIntelSyncRun createPendingRun(
            String operation,
            String ecosystem,
            String triggerSource,
            boolean forceFlag,
            String importFilePath) {
        reconcileStaleRunningJobs();
        Optional<VulnIntelSyncRun> running = syncRunRepository.findFirstByStatusOrderByStartedAtDesc("running");
        if (running.isPresent()) {
            throw new IllegalStateException("已有漏洞库任务正在后台运行，请等待完成后再试");
        }

        VulnIntelSyncRun run = new VulnIntelSyncRun();
        run.setOperation(operation);
        run.setEcosystem(ecosystem != null ? ecosystem.trim() : "all");
        run.setStatus("running");
        run.setStartedAt(LocalDateTime.now());
        run.setFilesProcessed(0);
        run.setEntriesUpserted(0);
        run.setSyncStage("starting");
        run.setTriggerSource(triggerSource);
        run.setForceFullDownload(forceFlag);
        run.setImportFilePath(importFilePath);
        return syncRunRepository.save(run);
    }

    private VulnIntelSyncRun dispatchRun(VulnIntelSyncRun run) {
        final Long runId = run.getId();
        if (workerSpawner.canSpawnWorker()) {
            try {
                workerSpawner.spawnWorker(runId);
                return run;
            } catch (Exception ex) {
                log.warn("Worker spawn failed runId={}, fallback in-process: {}", runId, ex.getMessage());
            }
        }

        if (!taskRunning.compareAndSet(false, true)) {
            failOrphanedRun(run, "无法启动后台任务（已有任务占用）");
            throw new IllegalStateException("已有漏洞库任务正在后台运行，请等待完成后再试");
        }
        syncExecutorPool.submit(new Runnable() {
            @Override
            public void run() {
                try {
                    syncExecutor.executeRun(runId);
                } catch (Throwable t) {
                    log.error("Vuln intel in-process task crashed runId={}: {}", runId, t.getMessage(), t);
                } finally {
                    taskRunning.set(false);
                }
            }
        });
        return run;
    }

    /**
     * 超时孤儿清理：只处理"确认无主"的 running 任务——
     * 进程内任务在跑（taskRunning）或 worker 进程存活时一律跳过，避免把长任务误判孤儿；
     * 清理走原子条件 UPDATE 且整体节流/容错，绝不阻塞或拖垮 status 轮询链路。
     */
    private void reconcileStaleRunningJobs() {
        syncRunRepository.findFirstByStatusOrderByStartedAtDesc("running").ifPresent(run -> {
            if (run.getStartedAt() == null
                    || !run.getStartedAt().isBefore(LocalDateTime.now().minusHours(STALE_RUNNING_HOURS))) {
                return;
            }
            if (!staleReconcileDue()) {
                return;
            }
            if (taskRunning.get()) {
                log.debug("Skip stale reconcile: in-process vuln intel task still active runId={}", run.getId());
                return;
            }
            if (run.getWorkerPid() != null && isProcessAlive(run.getWorkerPid())) {
                log.info("Skip stale reconcile: vuln intel worker still alive runId={} workerPid={}",
                        run.getId(), run.getWorkerPid());
                return;
            }
            try {
                failOrphanedRun(run, "任务超时中断（服务重启或异常退出）");
            } catch (Exception ex) {
                log.warn("Stale vuln intel reconcile failed runId={}: {}", run.getId(), ex.getMessage());
            }
        });
    }

    private boolean staleReconcileDue() {
        long now = System.currentTimeMillis();
        if (now - lastStaleReconcileAtMillis < STALE_RECONCILE_INTERVAL_MS) {
            return false;
        }
        lastStaleReconcileAtMillis = now;
        return true;
    }

    private void markOrphanedRunningJobs(String reason) {
        List<VulnIntelSyncRun> running = syncRunRepository.findByStatus("running");
        if (running.isEmpty()) {
            return;
        }
        for (VulnIntelSyncRun run : running) {
            if (run.getWorkerPid() != null && isProcessAlive(run.getWorkerPid())) {
                log.info("Keep running vuln intel job id={} workerPid={} (worker still alive)",
                        run.getId(), run.getWorkerPid());
                continue;
            }
            failOrphanedRun(run, reason);
        }
        taskRunning.set(false);
    }

    /** protected 以便单测覆写，避免测试进程真跑 ps/tasklist。 */
    protected boolean isProcessAlive(long pid) {
        if (pid <= 0) {
            return false;
        }
        try {
            String os = System.getProperty("os.name", "").toLowerCase();
            Process probe;
            if (os.contains("win")) {
                probe = new ProcessBuilder("cmd", "/c", "tasklist /FI \"PID eq " + pid + "\"").start();
            } else {
                probe = new ProcessBuilder("ps", "-p", String.valueOf(pid)).start();
            }
            probe.getOutputStream().close();
            return probe.waitFor() == 0;
        } catch (Exception ex) {
            return false;
        }
    }

    private void failOrphanedRun(VulnIntelSyncRun run, String reason) {
        if (syncRunRepository.markRunFailedIfRunning(run.getId(), LocalDateTime.now(), reason) > 0) {
            log.warn("Marked orphaned vuln intel sync run as failed id={} reason={}", run.getId(), reason);
        }
    }

    private boolean isWorkerProfile() {
        return activeProfiles != null && activeProfiles.contains("vuln-intel-worker");
    }

    public List<String> resolveEcosystems(String ecosystem) {
        if (!StringUtils.hasText(ecosystem) || "all".equalsIgnoreCase(ecosystem.trim())) {
            List<String> list = new ArrayList<String>();
            for (String part : syncEcosystemsConfig.split(",")) {
                if (StringUtils.hasText(part)) {
                    list.add(normalizeEcosystem(part.trim()));
                }
            }
            if (list.isEmpty()) {
                list.add("Maven");
                list.add("npm");
            }
            return list;
        }
        return Arrays.asList(normalizeEcosystem(ecosystem.trim()));
    }

    public String normalizeEcosystem(String ecosystem) {
        return EcosystemNormalizer.toOsv(ecosystem);
    }

    public List<String> configuredEcosystems() {
        return resolveEcosystems("all");
    }
}
