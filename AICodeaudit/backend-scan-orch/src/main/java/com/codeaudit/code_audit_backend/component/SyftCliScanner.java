package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 可选调用 Anchore Syft CLI 生成 SBOM 并解析为组件列表。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class SyftCliScanner {

    private final ScaRuntimeConfig scaRuntimeConfig;
    private final SyftJsonParser syftJsonParser;

    public List<ResolvedDependency> scan(Path artifactPath, List<String> warnings) {
        if (!scaRuntimeConfig.isSyftEnabled() || artifactPath == null || !Files.exists(artifactPath)) {
            return Collections.emptyList();
        }
        String binary = scaRuntimeConfig.getSyftBinary();
        if (!StringUtils.hasText(binary)) {
            return Collections.emptyList();
        }
        List<String> sink = warnings != null ? warnings : new ArrayList<String>();
        Process process = null;
        try {
            String target = buildSyftTarget(artifactPath);
            List<String> command = new ArrayList<String>();
            command.add(binary.trim());
            command.add("scan");
            command.add(target);
            command.add("-o");
            command.add("syft-json");
            command.add("-q");

            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectErrorStream(true);
            process = pb.start();
            final InputStream processOutput = process.getInputStream();
            final ByteArrayOutputStream outputBuffer = new ByteArrayOutputStream();
            final AtomicReference<Exception> outputReadFailure = new AtomicReference<Exception>();
            Thread outputReader = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        copyProcessOutput(processOutput, outputBuffer);
                    } catch (Exception ex) {
                        outputReadFailure.set(ex);
                    }
                }
            }, "syft-output-reader");
            outputReader.setDaemon(true);
            outputReader.start();

            boolean finished = process.waitFor(scaRuntimeConfig.getSyftTimeoutSeconds(), TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                joinQuietly(outputReader, 2000L);
                sink.add("Syft 扫描超时（" + scaRuntimeConfig.getSyftTimeoutSeconds() + "s）");
                return Collections.emptyList();
            }
            joinQuietly(outputReader, 5000L);
            if (outputReader.isAlive()) {
                sink.add("Syft 输出读取超时，已回退静态解析");
                return Collections.emptyList();
            }
            if (outputReadFailure.get() != null) {
                sink.add("Syft 输出读取失败，已回退静态解析");
                return Collections.emptyList();
            }
            byte[] output = outputBuffer.toByteArray();
            if (process.exitValue() != 0) {
                String err = new String(output, StandardCharsets.UTF_8);
                log.warn("Syft scan failed exit={} path={}: {}", process.exitValue(), artifactPath, truncate(err));
                sink.add("Syft 扫描失败（exit " + process.exitValue() + "），已回退静态解析");
                return Collections.emptyList();
            }
            List<ResolvedDependency> deps = syftJsonParser.parse(output, "syft-cli:" + artifactPath.getFileName());
            if (deps.isEmpty()) {
                sink.add("Syft 扫描完成但未识别到受支持生态的组件");
            }
            return deps;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            if (process != null) {
                process.destroyForcibly();
            }
            sink.add("Syft 扫描被中断，已停止组件补充扫描");
            return Collections.emptyList();
        } catch (Exception ex) {
            log.warn("Syft CLI unavailable for {}: {}", artifactPath, ex.getMessage());
            sink.add("Syft 不可用或未安装（" + ex.getMessage() + "），已回退静态解析");
            return Collections.emptyList();
        }
    }

    private static String buildSyftTarget(Path artifactPath) throws Exception {
        if (Files.isDirectory(artifactPath)) {
            return "dir:" + artifactPath.toAbsolutePath().normalize();
        }
        String name = artifactPath.getFileName().toString().toLowerCase();
        if (name.endsWith(".jar") || name.endsWith(".war") || name.endsWith(".ear")
                || name.endsWith(".zip") || name.endsWith(".rar")) {
            return "file:" + artifactPath.toAbsolutePath().normalize();
        }
        return "dir:" + artifactPath.toAbsolutePath().normalize();
    }

    private static void copyProcessOutput(InputStream in, ByteArrayOutputStream buffer) throws Exception {
        byte[] chunk = new byte[8192];
        int read;
        while ((read = in.read(chunk)) != -1) {
            buffer.write(chunk, 0, read);
        }
    }

    private static void joinQuietly(Thread thread, long millis) {
        try {
            thread.join(millis);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        }
    }

    private static String truncate(String value) {
        if (value == null) {
            return "";
        }
        return value.length() > 200 ? value.substring(0, 200) + "..." : value;
    }
}
