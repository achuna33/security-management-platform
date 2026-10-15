package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Maven 尽力拉取：失败 GAV 解析（真实 mvn 输出三格式）、-U 强刷命令与本地桩补齐。
 */
class MavenBestEffortTest {

    private final MavenDependencyFetcher fetcher = new MavenDependencyFetcher(new ScaRuntimeConfig(
            true, true, 500, 3, false, true, true, false, true, true, false,
            false, "syft", 180));

    @Test
    void parseFailedArtifactsCoversThreeMvnFormats() {
        // 真实输出格式 1：was not found in <repo> during a previous attempt
        String output1 = "[ERROR] \torg.jeecgframework.jimureport:jimureport-nosql-starter3:jar:2.5.0 "
                + "was not found in https://maven.aliyun.com/repository/public during a previous attempt.";
        // 格式 2：The POM for G:A:jar:V is missing
        String output2 = "[WARNING] The POM for org.example:missing-pom:jar:1.0.0 is missing, "
                + "no dependency information available";
        // 格式 3：[ERROR] dependency: G:A:jar:V (compile)
        String output3 = "[ERROR] dependency: com.foo:lost-lib:jar:2.1.3 (compile)";

        List<String> parsed = MavenDependencyFetcher.parseFailedArtifacts(
                output1 + "\n" + output2 + "\n" + output3);
        assertEquals(Arrays.asList(
                "org.jeecgframework.jimureport:jimureport-nosql-starter3:2.5.0",
                "org.example:missing-pom:1.0.0",
                "com.foo:lost-lib:2.1.3"), parsed);
    }

    @Test
    void parseFailedArtifactsDeduplicatesAndIgnoresNormalLines() {
        String output = "[ERROR] dependency: com.a:x:jar:1.0 (compile)\n"
                + "[ERROR]   com.a:x:jar:1.0 was not found in central\n"
                + "[INFO] Building app 1.0";
        List<String> parsed = MavenDependencyFetcher.parseFailedArtifacts(output);
        assertEquals(1, parsed.size());
        assertEquals("com.a:x:1.0", parsed.get(0));
        assertTrue(MavenDependencyFetcher.parseFailedArtifacts("[INFO] BUILD SUCCESS").isEmpty());
        assertTrue(MavenDependencyFetcher.parseFailedArtifacts(null).isEmpty());
    }

    @Test
    void buildCommandCarriesForceUpdateAndNoExclude() {
        List<String> command = fetcher.buildCommand(null, null);
        assertTrue(command.contains("-U"), "命令应带 -U 强刷失败缓存");
        assertTrue(command.stream().noneMatch(a -> a.startsWith("-DexcludeArtifactIds")));
        assertTrue(command.contains(MavenDependencyFetcher.COPY_DEPENDENCIES_GOAL));
    }

    @Test
    void splitGavReturnsPlainSegmentsForStubInstall() {
        // 桩写入需要纯 groupId/artifactId/version——含 ":" 的 groupId 会写出非法目录
        String[] three = MavenDependencyFetcher.splitGav("g.a:artifact:1.2.3");
        assertEquals("g.a", three[0]);
        assertEquals("artifact", three[1]);
        assertEquals("1.2.3", three[2]);
        // g:a:jar:classifier:v（5 段）——版本取末段
        String[] five = MavenDependencyFetcher.splitGav("g:a:jar:tests:2.0");
        assertEquals("g", five[0]);
        assertEquals("a", five[1]);
        assertEquals("2.0", five[2]);
    }

    @Test
    void firstErrorLineMatchesTypedGavForm() {
        // mvn 实际输出多为带类型的 g:a:jar:v，非三段 g:a:v
        String output = "[ERROR] dependency: org.foo:bar:jar:1.0 (compile)\n[INFO] BUILD FAILURE";
        assertEquals("[ERROR] dependency: org.foo:bar:jar:1.0 (compile)",
                MavenDependencyFetcher.firstErrorLine(output, "org.foo:bar:1.0"));
        // 三段直配仍生效
        assertEquals("[WARNING] org.foo:bar:1.0 was not found in central",
                MavenDependencyFetcher.firstErrorLine(
                        "[WARNING] org.foo:bar:1.0 was not found in central", "org.foo:bar:1.0"));
        assertEquals("依赖解析失败", MavenDependencyFetcher.firstErrorLine(null, "g:a:1"));
    }

    @Test
    void stubJarContainsPomPropertiesAndCleanupRemovesIt(@TempDir Path tempDir) throws Exception {
        Path m2 = tempDir.resolve("m2");
        Files.createDirectories(m2);
        assertTrue(MavenDependencyFetcher.installStub(
                "org.jeecgframework.jimureport", "jimureport-nosql-starter3", "2.5.0", m2));

        Path jar = m2.resolve("org/jeecgframework/jimureport/jimureport-nosql-starter3/2.5.0")
                .resolve("jimureport-nosql-starter3-2.5.0.jar");
        Path pom = jar.resolveSibling("jimureport-nosql-starter3-2.5.0.pom");
        assertTrue(Files.isRegularFile(jar));
        assertTrue(Files.isRegularFile(pom));
        // 桩 jar 是合法 zip 且 pom.properties 坐标正确（SCA 坐标识别）
        try (java.util.zip.ZipInputStream zip = new java.util.zip.ZipInputStream(Files.newInputStream(jar))) {
            java.util.zip.ZipEntry entry;
            boolean hasProps = false;
            while ((entry = zip.getNextEntry()) != null) {
                if (entry.getName().equals(
                        "META-INF/maven/org.jeecgframework.jimureport/jimureport-nosql-starter3/pom.properties")) {
                    hasProps = true;
                }
            }
            assertTrue(hasProps, "桩 jar 应含 pom.properties");
        }
        String pomText = new String(Files.readAllBytes(pom), StandardCharsets.UTF_8);
        assertTrue(pomText.contains("<artifactId>jimureport-nosql-starter3</artifactId>"));

        // 清扫后桩与 sidecar 消失
        MavenDependencyFetcher.cleanupStaleStubs(m2);
        assertFalse(Files.exists(jar));
        assertFalse(Files.exists(pom));
        assertFalse(Files.exists(m2.resolve(MavenDependencyFetcher.STUB_SIDECAR_NAME)));
    }

    /**
     * 桩 mvn 脚本：桩 jar 出现前退出 1（输出缺失 GAV），出现后退出 0（成功）。
     * 验证 best-effort：缺失 GAV 被本地桩补齐 → 第 2 轮成功 → 1 条失败记录 → 桩运行后清理。
     */
    @Test
    void bestEffortStubsMissingGavAndReturnsFailure(@TempDir Path tempDir) throws Exception {
        Path project = tempDir.resolve("proj");
        Files.createDirectories(project.resolve("target"));
        Files.write(project.resolve("pom.xml"), "<project/>".getBytes(StandardCharsets.UTF_8));
        Path m2 = tempDir.resolve("repo");
        // pull 的 cacheRoot 下实际仓库目录为 m2-repo（MAVEN_REPO_DIR）
        Path stubJar = m2.resolve(MavenDependencyFetcher.MAVEN_REPO_DIR)
                .resolve("org/jeecgframework/jimureport/jimureport-nosql-starter3/2.5.0")
                .resolve("jimureport-nosql-starter3-2.5.0.jar");
        Path marker = tempDir.resolve("calls.txt");
        Path stubMvn = tempDir.resolve("stub-mvn.sh");
        // 桩 mvn：检查桩 jar 是否已被 fetcher 写入——未写入则报缺失并失败，写入则成功
        Files.write(stubMvn, Arrays.asList(
                "#!/bin/sh",
                "echo \"call: $@\" >> \"" + marker + "\"",
                "if [ ! -f \"" + stubJar + "\" ]; then",
                "  echo '[ERROR] dependency: org.jeecgframework.jimureport:jimureport-nosql-starter3:jar:2.5.0 (compile)'",
                "  echo '[ERROR] Failed to execute goal on project jimureport-example'",
                "  exit 1",
                "fi",
                "echo '[INFO] BUILD SUCCESS'",
                "exit 0"), StandardCharsets.UTF_8);
        Files.setPosixFilePermissions(stubMvn, PosixFilePermissions.fromString("rwxr-xr-x"));

        MavenDependencyFetcher local = new MavenDependencyFetcher(new ScaRuntimeConfig(
                true, true, 500, 3, false, true, true, false, true, true, false,
                false, "syft", 180));
        ReflectionTestUtils.setField(local, "mavenBinary", stubMvn.toString());
        ReflectionTestUtils.setField(local, "timeoutSeconds", 60L);

        List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> failures =
                local.pull(project, m2);

        // 第 1 轮失败 → 桩写入（正确 Maven 布局路径）→ 第 2 轮成功（脚本检测桩存在即 SUCCESS）
        String calls = new String(Files.readAllBytes(marker), StandardCharsets.UTF_8);
        assertTrue(calls.contains("-U"), "命令应带 -U: " + calls);
        int rounds = calls.split("call:").length - 1;
        assertEquals(2, rounds, "第 2 轮应成功（多于 2 轮=桩未生效）: " + calls);
        assertEquals(1, failures.size());
        assertEquals("org.jeecgframework.jimureport:jimureport-nosql-starter3", failures.get(0).getName());
        assertEquals("2.5.0", failures.get(0).getVersion());
        assertTrue(failures.get(0).getError().contains("空桩"), "error 应标注空桩占位: " + failures.get(0).getError());
        // 成功后桩被清理
        assertFalse(Files.exists(stubJar), "运行后桩应清理");
        assertFalse(Files.exists(m2.resolve(MavenDependencyFetcher.STUB_SIDECAR_NAME)));
    }
}
