package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermission;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Maven 依赖拉取器：pom.xml → mvn dependency:copy-dependencies 到包内 target/dependency。
 * <p>
 * 仓库地址三级决策：① 平台设置的 Nexus 私服（生成临时 settings.xml，mirror * 指向
 * {@code {baseUrl}/repository/{repository}}，凭证写入 server 节点）；② 服务端配置的
 * {@code dependency-fetch.maven.settings-xml}；③ mvn 默认行为。
 * <p>
 * 已知限制：多模块间 reactor 依赖未经打包时 copy-dependencies 可能报错；
 * mvn 解析 pom 会加载其声明的 build extensions（与任何 CI 执行 mvn 同级风险）。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class MavenDependencyFetcher implements DependencyPuller {

    static final String COPY_DEPENDENCIES_GOAL = "dependency:copy-dependencies";
    static final String MAVEN_REPO_DIR = "m2-repo";
    private static final String NEXUS_MIRROR_ID = "platform-nexus";

    private final ScaRuntimeConfig scaRuntimeConfig;

    @Value("${dependency-fetch.maven.binary:mvn}")
    private String mavenBinary;

    /** 平台设置未启用 Nexus 时使用的 settings.xml 路径（如镜像私服配置）。 */
    @Value("${dependency-fetch.maven.settings-xml:}")
    private String configuredSettingsXml;

    @Value("${dependency-fetch.timeout-seconds:1800}")
    private long timeoutSeconds;

    @Override
    public String ecosystem() {
        return "maven";
    }

    @Override
    public boolean applies(Path sourceDir) {
        return sourceDir != null && Files.isRegularFile(sourceDir.resolve("pom.xml"));
    }

    @Override
    public List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> pull(Path sourceDir, Path cacheRoot) {
        if (sourceDir == null || !Files.isRegularFile(sourceDir.resolve("pom.xml"))) {
            log.info("Maven dependency fetch skipped: no root pom.xml under {}", sourceDir);
            return java.util.Collections.emptyList();
        }
        boolean temporarySettings = false;
        Path settingsFile;
        if (nexusReady()) {
            settingsFile = writeTempNexusSettings();
            temporarySettings = true;
        } else {
            settingsFile = resolveConfiguredSettings();
        }
        try {
            Path mavenRepoLocal = cacheRoot != null ? cacheRoot.resolve(MAVEN_REPO_DIR) : null;
            if (mavenRepoLocal != null) {
                try {
                    Files.createDirectories(mavenRepoLocal);
                } catch (IOException ex) {
                    throw new IllegalStateException("Maven 本地仓库目录创建失败: " + ex.getMessage(), ex);
                }
            }
            return bestEffortCopyDependencies(sourceDir, mavenRepoLocal, settingsFile);
        } catch (RuntimeException ex) {
            // 工具链缺失/超时/中断等执行层失败：转为失败记录而非异常（保存不阻断，进页气泡提示）
            log.warn("Maven dependency fetch aborted: {}", ex.getMessage());
            return java.util.Collections.singletonList(new com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO(
                    "maven", "mvn", "", ex.getMessage()));
        } finally {
            if (temporarySettings) {
                deleteQuietly(settingsFile);
            }
        }
    }

    /**
     * 尽力拉取循环（≤{@value #MAX_RETRY_ROUNDS} 轮）：失败 → 解析输出提取缺失 GAV →
     * 在本地 m2 仓库写入最小桩制品（空 jar + 最小 pom，含 pom.properties 坐标）→ 带 {@code -U} 重跑。
     * 桩让整棵依赖树解析成功，copy-dependencies 全量复制真实 jar（能拉多少拉多少）；
     * 成功/终止后清理桩（sidecar 兜底崩溃残留），失败清单照记（error 标注占位）。
     */
    private List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> bestEffortCopyDependencies(
            Path sourceDir, Path mavenRepoLocal, Path settingsFile) {
        cleanupStaleStubs(mavenRepoLocal);
        java.util.LinkedHashMap<String, com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> failures =
                new java.util.LinkedHashMap<String, com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO>();
        java.util.List<String> stubbedGavs = new java.util.ArrayList<String>();
        try {
            for (int round = 1; round <= MAX_RETRY_ROUNDS; round++) {
                List<String> command = buildCommand(mavenRepoLocal, settingsFile);
                log.info("Maven dependency fetch round {}/{}: {}", round, MAX_RETRY_ROUNDS,
                        String.join(" ", command));
                ExternalProcessRunner.Result result = ExternalProcessRunner.runCollect(
                        sourceDir, command, null, timeoutSeconds, "Maven 依赖拉取");
                if (result.exitCode == 0) {
                    log.info("Maven dependencies fetched under {} (stubbed={})", sourceDir, stubbedGavs.size());
                    return new java.util.ArrayList<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO>(
                            failures.values());
                }
                List<String> newlyFailed = parseFailedArtifacts(result.output);
                if (!newlyFailed.isEmpty()) {
                    log.warn("Maven dependency fetch round {} exited {}: missing artifacts {}",
                            round, result.exitCode, newlyFailed);
                }
                boolean stubbedAny = false;
                for (String gav : newlyFailed) {
                    if (failures.containsKey(gav) || stubbedGavs.contains(gav)) {
                        continue;
                    }
                    String[] parts = splitGav(gav);
                    String failureName = parts[1].isEmpty() ? parts[0] : parts[0] + ":" + parts[1];
                    failures.put(gav, new com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO(
                            "maven", failureName, parts[2],
                            "构件缺失（已用空桩占位，包内无该构件代码）: " + firstErrorLine(result.output, gav)));
                    if (installStub(parts[0], parts[1], parts[2], mavenRepoLocal)) {
                        stubbedGavs.add(gav);
                        stubbedAny = true;
                    }
                }
                if (!stubbedAny) {
                    // 输出稳定（无新失败项可桩补）：非解析类失败（如工具/插件错误），记录后终止
                    log.warn("Maven dependency fetch stopped after round {} (exit {}) with {} failures, "
                            + "output: {}", round, result.exitCode, failures.size(),
                            ExternalProcessRunner.sanitizeOutput(result.output));
                    if (failures.isEmpty()) {
                        failures.put("maven:unknown:", new com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO(
                                "maven", "maven", "",
                                "构建失败（非构件缺失）: " + ExternalProcessRunner.sanitizeOutput(result.output)));
                    }
                    log.warn("Maven dependency fetch stopped after round {} with {} failures, output stable",
                            round, failures.size());
                    return new java.util.ArrayList<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO>(
                            failures.values());
                }
            }
            log.warn("Maven dependency fetch exhausted {} rounds, {} failures", MAX_RETRY_ROUNDS, failures.size());
            return new java.util.ArrayList<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO>(failures.values());
        } finally {
            cleanupStubs(mavenRepoLocal);
        }
    }

    private static final int MAX_RETRY_ROUNDS = 4;

    /** GAV 三段拆分："g:a:v" → [groupId, artifactId, version]；格式异常时兜底不崩。 */
    static String[] splitGav(String gav) {
        String[] seg = gav.split(":");
        if (seg.length >= 3) {
            return new String[] { seg[0], seg[1], seg[seg.length - 1] };
        }
        return new String[] { gav, "", "" };
    }

    /** 从 mvn 输出提取失败 GAV（去重、保持出现顺序）。覆盖三种格式：
     *  {@code G:A:jar:V was not found in url}、{@code The POM for G:A:jar:V is missing}、
     *  {@code [ERROR] dependency: G:A:jar:V (compile)}。 */
    static java.util.List<String> parseFailedArtifacts(String mvnOutput) {
        java.util.List<String> found = new java.util.ArrayList<String>();
        if (mvnOutput == null || mvnOutput.isEmpty()) {
            return found;
        }
        java.util.regex.Matcher matcher = FAILED_GAV_PATTERN.matcher(mvnOutput);
        while (matcher.find()) {
            String gav = matcher.group(1) + ":" + matcher.group(2) + ":" + matcher.group(4);
            if (!found.contains(gav)) {
                found.add(gav);
            }
        }
        return found;
    }

    private static final java.util.regex.Pattern FAILED_GAV_PATTERN = java.util.regex.Pattern.compile(
            "([\\w.\\-]+):([\\w.\\-]+):(jar|war|ear):([\\w.\\-]+)"
                    + "(?:\\s+was not found in|\\s+is missing|\\s*\\()");

    /** 提取该 GAV 的首条 ERROR/WARNING 行摘要（≤160 字符）；同时匹配 "g:a:v" 与带类型的 "g:a:jar:v"。 */
    static String firstErrorLine(String output, String gav) {
        if (output == null) {
            return "依赖解析失败";
        }
        String[] needles = typedNeedles(gav);
        for (String line : output.split("\\R")) {
            for (String needle : needles) {
                if (line.contains(needle) && (line.contains("[ERROR]") || line.contains("[WARNING]"))) {
                    String trimmed = line.trim();
                    return trimmed.length() > 160 ? trimmed.substring(0, 160) + "…" : trimmed;
                }
            }
        }
        return "依赖解析失败";
    }

    /** "g:a:v" → [g:a:v, g:a:jar:v, g:a:war:v, g:a:ear:v]（非法格式退化为原串）。 */
    private static String[] typedNeedles(String gav) {
        String[] seg = gav.split(":");
        if (seg.length != 3) {
            return new String[] { gav };
        }
        return new String[] {
                gav,
                seg[0] + ":" + seg[1] + ":jar:" + seg[2],
                seg[0] + ":" + seg[1] + ":war:" + seg[2],
                seg[0] + ":" + seg[1] + ":ear:" + seg[2] };
    }

    List<String> buildCommand(Path mavenRepoLocal, Path settingsFile) {
        List<String> command = new ArrayList<String>();
        command.add(mavenBinary == null || !StringUtils.hasText(mavenBinary.trim())
                ? "mvn" : mavenBinary.trim());
        command.add("-B");
        // Maven 3.6.1+；屏蔽逐构件传输日志，避免输出缓冲膨胀
        command.add("--no-transfer-progress");
        // 强制刷新 .lastUpdated 失败缓存：私服补装构件后立即可拉，无需等缓存过期
        command.add("-U");
        if (settingsFile != null) {
            command.add("-s");
            command.add(settingsFile.toString());
        }
        if (mavenRepoLocal != null) {
            command.add("-Dmaven.repo.local=" + mavenRepoLocal);
        }
        command.add(COPY_DEPENDENCIES_GOAL);
        // runtime = compile + runtime 传递依赖；排除 test-only 制品
        command.add("-DincludeScope=runtime");
        return command;
    }

    //
    // 本地桩补齐：缺失 GAV 写入最小制品让整棵树解析成功，copy-dependencies 全量复制真实 jar。
    // 桩 jar 为空 zip + META-INF/maven/{g}/{a}/pom.properties（SCA 按坐标识别）；
    // 运行后即清（防本地桩遮蔽私服真实构件），sidecar 记录兜底崩溃残留。
    //

    static final String STUB_SIDECAR_NAME = ".stubbed-gavs.txt";

    /** 写入最小桩制品（jar+pom）；mavenRepoLocal 为 null 时视为无本地仓库，跳过。 */
    static boolean installStub(String groupId, String artifactId, String version, Path mavenRepoLocal) {
        if (mavenRepoLocal == null || !StringUtils.hasText(groupId) || !StringUtils.hasText(artifactId)
                || !StringUtils.hasText(version)) {
            return false;
        }
        try {
            Path artifactDir = mavenRepoLocal.resolve(groupId.replace('.', '/'))
                    .resolve(artifactId).resolve(version);
            Files.createDirectories(artifactDir);
            Path jarPath = artifactDir.resolve(artifactId + "-" + version + ".jar");
            writeStubJar(jarPath, groupId, artifactId, version);
            Path pomPath = artifactDir.resolve(artifactId + "-" + version + ".pom");
            Files.write(pomPath, buildStubPom(groupId, artifactId, version)
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8));
            appendStubSidecar(mavenRepoLocal, groupId + ":" + artifactId + ":" + version);
            // WARN 级：容器默认日志级别下可见（桩补齐是排障关键事件）
            log.warn("Maven stub installed for missing artifact {}:{}:{}", groupId, artifactId, version);
            return true;
        } catch (Exception ex) {
            log.warn("Install maven stub failed for {}:{}:{}: {}", groupId, artifactId, version, ex.getMessage());
            return false;
        }
    }

    /** 空内容 zip + pom.properties（SCA 坐标识别）。 */
    static void writeStubJar(Path jarPath, String groupId, String artifactId, String version) throws IOException {
        String properties = "#generated=true\n"
                + "#" + java.time.LocalDate.now() + "T" + java.time.LocalTime.now().withNano(0) + "\n"
                + "groupId=" + groupId + "\n"
                + "artifactId=" + artifactId + "\n"
                + "version=" + version + "\n";
        try (java.util.zip.ZipOutputStream zip = new java.util.zip.ZipOutputStream(
                Files.newOutputStream(jarPath))) {
            java.util.zip.ZipEntry metaInf = new java.util.zip.ZipEntry("META-INF/");
            zip.putNextEntry(metaInf);
            zip.closeEntry();
            java.util.zip.ZipEntry mavenDir = new java.util.zip.ZipEntry("META-INF/maven/");
            zip.putNextEntry(mavenDir);
            zip.closeEntry();
            java.util.zip.ZipEntry groupDir = new java.util.zip.ZipEntry("META-INF/maven/" + groupId + "/");
            zip.putNextEntry(groupDir);
            zip.closeEntry();
            java.util.zip.ZipEntry artifactDir = new java.util.zip.ZipEntry(
                    "META-INF/maven/" + groupId + "/" + artifactId + "/");
            zip.putNextEntry(artifactDir);
            zip.closeEntry();
            java.util.zip.ZipEntry props = new java.util.zip.ZipEntry(
                    "META-INF/maven/" + groupId + "/" + artifactId + "/pom.properties");
            zip.putNextEntry(props);
            zip.write(properties.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            zip.closeEntry();
        }
    }

    static String buildStubPom(String groupId, String artifactId, String version) {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n"
                + "  <modelVersion>4.0.0</modelVersion>\n"
                + "  <groupId>" + escapeXml(groupId) + "</groupId>\n"
                + "  <artifactId>" + escapeXml(artifactId) + "</artifactId>\n"
                + "  <version>" + escapeXml(version) + "</version>\n"
                + "  <packaging>jar</packaging>\n"
                + "</project>\n";
    }

    /** 删除本轮写入的桩（jar+pom），桩目录留空不删（Maven 目录布局无害）。 */
    static void cleanupStubsOf(Path mavenRepoLocal, java.util.List<String> gavs) {
        if (mavenRepoLocal == null || gavs == null) {
            return;
        }
        for (String gav : gavs) {
            deleteQuietlyFromGav(mavenRepoLocal, gav);
        }
    }

    /** 按 sidecar 清扫崩溃残留的桩（下次运行开始时调用）。 */
    static void cleanupStaleStubsBy(Path mavenRepoLocal) {
        if (mavenRepoLocal == null) {
            return;
        }
        Path sidecar = mavenRepoLocal.resolve(STUB_SIDECAR_NAME);
        if (!Files.isRegularFile(sidecar)) {
            return;
        }
        try {
            for (String line : Files.readAllLines(sidecar, java.nio.charset.StandardCharsets.UTF_8)) {
                String gav = line.trim();
                if (gav.isEmpty()) {
                    continue;
                }
                deleteQuietlyFromGav(mavenRepoLocal, gav);
            }
            Files.deleteIfExists(sidecar);
        } catch (Exception ex) {
            log.warn("Cleanup stale maven stubs failed: {}", ex.getMessage());
        }
    }

    private static void appendStubSidecar(Path mavenRepoLocal, String gav) throws IOException {
        Path sidecar = mavenRepoLocal.resolve(STUB_SIDECAR_NAME);
        java.util.List<String> lines = Files.isRegularFile(sidecar)
                ? Files.readAllLines(sidecar, java.nio.charset.StandardCharsets.UTF_8)
                : new java.util.ArrayList<String>();
        if (!lines.contains(gav)) {
            lines.add(gav);
        }
        Files.write(sidecar, lines, java.nio.charset.StandardCharsets.UTF_8);
    }

    /** 按 sidecar 清扫崩溃残留的桩（下次运行开始时调用）。 */
    static void cleanupStaleStubs(Path mavenRepoLocal) {
        cleanupStaleStubsBy(mavenRepoLocal);
    }

    /** 删除本轮写入的桩并清空 sidecar。 */
    static void cleanupStubs(Path mavenRepoLocal, java.util.List<String> gavs) {
        cleanupStubsOf(mavenRepoLocal, gavs);
        if (mavenRepoLocal != null) {
            try {
                Files.deleteIfExists(mavenRepoLocal.resolve(STUB_SIDECAR_NAME));
            } catch (Exception ignored) {
            }
        }
    }

    static void cleanupStubs(Path mavenRepoLocal) {
        // 无参版本：清空本轮 sidecar 记录的桩
        cleanupStaleStubsBy(mavenRepoLocal);
    }

    /** 按 "g:a:v" 解析并删除桩 jar+pom；格式异常忽略。 */
    private static void deleteQuietlyFromGav(Path mavenRepoLocal, String gav) {
        try {
            String[] seg = gav.split(":");
            if (seg.length < 3) {
                return;
            }
            String groupId = seg[0];
            String artifactId = seg[1];
            String version = seg[seg.length - 1];
            Path artifactDir = mavenRepoLocal.resolve(groupId.replace('.', '/'))
                    .resolve(artifactId).resolve(version);
            Files.deleteIfExists(artifactDir.resolve(artifactId + "-" + version + ".jar"));
            Files.deleteIfExists(artifactDir.resolve(artifactId + "-" + version + ".pom"));
        } catch (Exception ignored) {
        }
    }

    /** Nexus 已启用且 Base URL、仓库名齐备才走平台私服；缺任一项回退配置链。 */
    boolean nexusReady() {
        return scaRuntimeConfig != null
                && scaRuntimeConfig.isNexusEnabled()
                && StringUtils.hasText(scaRuntimeConfig.getNexusBaseUrl())
                && StringUtils.hasText(scaRuntimeConfig.getNexusRepository());
    }

    String nexusMirrorUrl() {
        return ScaRuntimeConfig.normalizeBaseUrl(scaRuntimeConfig.getNexusBaseUrl())
                + "/repository/" + scaRuntimeConfig.getNexusRepository().trim();
    }

    /** Nexus 临时 settings.xml 生成失败时回退 mvn 默认行为（返回 null）。 */
    Path writeTempNexusSettings() {
        try {
            Path temp = Files.createTempFile("maven-dependency-settings-", ".xml");
            restrictToOwner(temp);
            Files.write(temp, buildNexusSettingsXml(
                    nexusMirrorUrl(),
                    scaRuntimeConfig.getNexusUsername(),
                    scaRuntimeConfig.getNexusPassword()).getBytes(StandardCharsets.UTF_8));
            return temp;
        } catch (IOException ex) {
            log.warn("Generate Nexus settings.xml failed, fallback to default maven settings: {}",
                    ex.getMessage());
            return null;
        }
    }

    /** 配置文件指定的 settings.xml；未配置或文件缺失返回 null（mvn 默认）。 */
    Path resolveConfiguredSettings() {
        if (StringUtils.hasText(configuredSettingsXml)) {
            Path configured = Paths.get(configuredSettingsXml.trim());
            if (Files.isRegularFile(configured)) {
                return configured;
            }
            log.warn("dependency-fetch.maven.settings-xml configured but missing: {}", configuredSettingsXml);
        }
        return null;
    }

    static String buildNexusSettingsXml(String mirrorUrl, String username, String password) {
        StringBuilder xml = new StringBuilder();
        xml.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        xml.append("<settings xmlns=\"http://maven.apache.org/SETTINGS/1.0.0\">\n");
        xml.append("  <mirrors>\n    <mirror>\n      <id>").append(NEXUS_MIRROR_ID).append("</id>\n");
        xml.append("      <mirrorOf>*</mirrorOf>\n");
        xml.append("      <url>").append(escapeXml(mirrorUrl)).append("</url>\n");
        xml.append("    </mirror>\n  </mirrors>\n");
        if (StringUtils.hasText(username)) {
            xml.append("  <servers>\n    <server>\n      <id>").append(NEXUS_MIRROR_ID).append("</id>\n");
            xml.append("      <username>").append(escapeXml(username.trim())).append("</username>\n");
            if (StringUtils.hasText(password)) {
                xml.append("      <password>").append(escapeXml(password)).append("</password>\n");
            }
            xml.append("    </server>\n  </servers>\n");
        }
        xml.append("</settings>\n");
        return xml.toString();
    }

    static String escapeXml(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&apos;");
    }

    private static void restrictToOwner(Path path) {
        try {
            Set<PosixFilePermission> permissions = new HashSet<PosixFilePermission>(
                    Arrays.asList(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
                            PosixFilePermission.OWNER_EXECUTE));
            Files.setPosixFilePermissions(path, permissions);
        } catch (Exception ignored) {
            // 非 POSIX 文件系统（如 Windows）无权限语义
        }
    }

    private static void deleteQuietly(Path path) {
        if (path == null) {
            return;
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
        }
    }
}
