package com.codeaudit.code_audit_backend.vulnintel;

import com.codeaudit.code_audit_backend.analysis.worker.WorkerLogStore;
import com.codeaudit.common.log.BoundedProcessLogCapture;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * 从 Web 进程 spawn 独立 Worker 子进程执行漏洞库同步。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class VulnIntelWorkerProcessSpawner {

    private final VulnIntelSyncRunRepository syncRunRepository;
    private final VulnIntelProxyRuntimeConfig proxyRuntimeConfig;
    private final WorkerLogStore workerLogStore;

    @Value("${vuln.intel.sync.worker-enabled:true}")
    private boolean workerEnabled;

    @Value("${vuln.intel.sync.worker-java-home:}")
    private String workerJavaHome;

    @Value("${vuln.intel.sync.worker-jar-path:}")
    private String workerJarPath;

    public boolean isWorkerEnabled() {
        return workerEnabled;
    }

    public boolean canSpawnWorker() {
        return workerEnabled && resolveJarPath() != null;
    }

    public void spawnWorker(Long runId) {
        if (!workerEnabled) {
            throw new IllegalStateException("Worker 模式未启用");
        }
        String jarPath = resolveJarPath();
        if (jarPath == null) {
            throw new IllegalStateException("无法定位后端 JAR，开发模式下将回退进程内执行");
        }
        List<String> command = buildCommand(jarPath, runId);
        Process process;
        try {
            ProcessBuilder builder = new ProcessBuilder(command);
            builder.directory(new File(System.getProperty("user.dir")));
            builder.redirectErrorStream(true);
            process = builder.start();
        } catch (Exception spawnError) {
            // spawn 失败也要留痕：否则 run 详情看不到任何 worker 日志，只有一条启动异常
            workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_VULNINTEL, String.valueOf(runId),
                    "VULNINTEL_SYNC", WorkerLogStore.SOURCE_SPAWN_FAILED,
                    "CLI worker 进程启动失败 command=" + (command.isEmpty() ? "" : command.get(0))
                            + "\n" + spawnError);
            throw new IllegalStateException("启动 Worker 子进程失败: " + spawnError.getMessage(), spawnError);
        }
        try {
            // worker 日志统一通道：有界捕获到 logs/worker/vulnintel-<runId>.log（脱敏+随 run 清理），
            // 取代旧 logs/vuln-intel-worker-<runId>.log 散点直写（无上限无清理）
            BoundedProcessLogCapture capture = workerLogStore
                    .newCapture(process.getInputStream(), WorkerLogStore.OWNER_VULNINTEL, String.valueOf(runId))
                    .start();
            long pid = processPid(process);
            syncRunRepository.findById(runId).ifPresent(run -> {
                run.setWorkerPid(pid > 0 ? pid : null);
                syncRunRepository.save(run);
            });
            log.info("Spawned vuln intel worker runId={} pid={} jar={} log={}",
                    runId, pid, jarPath, capture.file().toAbsolutePath());
        } catch (Exception ex) {
            throw new IllegalStateException("启动 Worker 子进程失败: " + ex.getMessage(), ex);
        }
    }

    private List<String> buildCommand(String jarPath, Long runId) {
        List<String> command = new ArrayList<String>();
        command.add(resolveJavaBinary());
        for (String jvmArg : proxyRuntimeConfig.toWorkerJvmArgs()) {
            command.add(jvmArg);
        }
        command.add("-Dspring.profiles.active=vuln-intel-worker");
        command.add("-jar");
        command.add(jarPath);
        command.add(VulnIntelWorkerMode.RUN_ID_ARG + runId);
        return command;
    }

    private String resolveJavaBinary() {
        if (StringUtils.hasText(workerJavaHome)) {
            return workerJavaHome.replaceAll("/+$", "") + File.separator + "bin" + File.separator + "java";
        }
        String javaHome = System.getProperty("java.home");
        if (StringUtils.hasText(javaHome)) {
            return javaHome + File.separator + "bin" + File.separator + "java";
        }
        return "java";
    }

    private String resolveJarPath() {
        if (StringUtils.hasText(workerJarPath)) {
            return workerJarPath;
        }
        try {
            // M1 拆分后启动类归 backend 进程;用本类定位 jar 等价(同一 classpath)
            if (VulnIntelWorkerProcessSpawner.class.getProtectionDomain().getCodeSource() == null) {
                return null;
            }
            String path = VulnIntelWorkerProcessSpawner.class.getProtectionDomain()
                    .getCodeSource().getLocation().toURI().getPath();
            if (path != null && path.endsWith(".jar")) {
                return path;
            }
        } catch (Exception ex) {
            log.debug("Unable to resolve jar path from code source: {}", ex.getMessage());
        }
        return null;
    }

    private long processPid(Process process) {
        try {
            java.lang.reflect.Field pidField = process.getClass().getDeclaredField("pid");
            pidField.setAccessible(true);
            return pidField.getInt(process);
        } catch (Exception ignore) {
            // Java 9+
        }
        try {
            return ((Number) Process.class.getMethod("pid").invoke(process)).longValue();
        } catch (Exception ignore) {
            return -1L;
        }
    }
}
