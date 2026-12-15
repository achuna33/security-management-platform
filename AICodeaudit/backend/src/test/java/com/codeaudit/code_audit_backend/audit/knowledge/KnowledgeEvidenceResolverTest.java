package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeEvidenceResolver.FactEvidence;
import com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeEvidenceResolver.Resolution;
import com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeEvidenceResolver.Status;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.bogusClass;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.entries;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.put;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.sha256Prefix;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.utf8;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.writeArchive;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.zip;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.Mockito.times;

/**
 * 证据解析顺序（方案 §4.2）逐条验证，用真实 zip 夹具（含内嵌 jar）。
 */
class KnowledgeEvidenceResolverTest {

    static final String FILE_UUID = "artifact-uuid";
    static final String WEB_CONFIG = "src/main/java/com/acme/mall/config/WebMvcConfig.java";
    static final String ROLE_GATE = "src/main/java/com/acme/mall/auth/RoleGateInterceptor.java";
    static final String YML = "src/main/resources/application.yml";
    static final String TOP_CLASS = "com/acme/top/TopService.class";
    static final String NESTED_JAR = "lib/demo-lib.jar";

    @TempDir
    Path dir;

    Map<String, byte[]> archive;

    @BeforeEach
    void setUp() throws IOException {
        archive = entries();
        put(archive, WEB_CONFIG, "class WebMvcConfig {}");
        put(archive, ROLE_GATE, "class RoleGateInterceptor { class Handler {} }");
        put(archive, YML, "mall:\n  console:\n    area-patterns: /api/console/**\n");
        put(archive, "pom.xml", "<project/>");
        put(archive, "module-a/Common.java", "class Common {}");
        put(archive, "module-b/Common.java", "class Common {}");
        archive.put(TOP_CLASS, bogusClass("top"));
        archive.put("BOOT-INF/classes/com/acme/boot/Foo.class", bogusClass("foo"));
        put(archive, "src/main/java/com/acme/boot/Foo.java", "class Foo {}");
        Map<String, byte[]> inner = entries();
        inner.put("com/acme/lib/AuthFilter.class", bogusClass("filter"));
        inner.put("com/acme/lib/Outer.class", bogusClass("outer"));
        inner.put("com/acme/lib/Outer$Inner.class", bogusClass("inner"));
        put(inner, "com/acme/lib/OnlySource.java", "class OnlySource {}");
        inner.put("META-INF/MANIFEST.MF", utf8("Manifest-Version: 1.0\n"));
        archive.put(NESTED_JAR, zip(inner));
    }

    private KnowledgeEvidenceResolver open() throws IOException {
        writeArchive(dir, FILE_UUID, archive);
        // file_uuid 不带扩展名：按归档会话的前缀匹配规则定位到 .zip
        KnowledgeEvidenceResolver resolver = KnowledgeEvidenceResolver.open(dir.toString(), FILE_UUID);
        assertTrue(resolver.isAvailable());
        return resolver;
    }

    // ── 第 2、3 步：顶层精确、唯一后缀、多义 ───────────────────

    @Test
    void exactTopLevelEntryIsVerifiedWithLegacyFingerprint() throws IOException {
        try (KnowledgeEvidenceResolver resolver = open()) {
            Resolution resolution = resolver.resolve(YML);
            assertEquals(Status.VERIFIED, resolution.getStatus());
            assertEquals(YML, resolution.getSourceFile());
            // 与旧实现同口径：条目原始字节前 512KB 的 SHA-256
            assertEquals(sha256Prefix(archive.get(YML)), resolution.getSha256());
        }
    }

    @Test
    void uniqueSuffixAndAmbiguousSuffix() throws IOException {
        try (KnowledgeEvidenceResolver resolver = open()) {
            Resolution suffix = resolver.resolve("application.yml");
            assertEquals(Status.VERIFIED, suffix.getStatus());
            assertEquals(YML, suffix.getSourceFile());
            assertTrue(suffix.getDetail().startsWith("唯一后缀"));

            Resolution exactBare = resolver.resolve("pom.xml");
            assertEquals(Status.VERIFIED, exactBare.getStatus());
            assertTrue(exactBare.getDetail().startsWith("顶层精确"));

            Resolution ambiguous = resolver.resolve("Common.java");
            assertEquals(Status.AMBIGUOUS, ambiguous.getStatus());
            assertTrue(ambiguous.getDetail().contains("module-a/Common.java"));
            assertTrue(ambiguous.getDetail().contains("module-b/Common.java"));
        }
    }

    // ── 第 1 步：规范化 ───────────────────────────────────────

    @Test
    void normalizationStripsLineSuffixesQuotesAndSeparators() throws IOException {
        try (KnowledgeEvidenceResolver resolver = open()) {
            for (String ref : new String[]{
                    "`" + YML + ":37`", YML + "#L12-L15", "src\\main\\resources\\application.yml",
                    "./pom.xml", "\"pom.xml\"", "pom.xml:12,15", "「" + YML + "」:3-9"}) {
                assertEquals(Status.VERIFIED, resolver.resolve(ref).getStatus(), "ref=" + ref);
            }
            for (String ref : new String[]{
                    "com.acme.top.TopService#run:12", "com.acme.top.TopService.java",
                    "**com.acme.top.TopService**"}) {
                Resolution resolution = resolver.resolve(ref);
                assertEquals(Status.VERIFIED, resolution.getStatus(), "ref=" + ref);
                assertEquals(TOP_CLASS, resolution.getSourceFile(), "ref=" + ref);
            }
        }
    }

    // ── 第 4 步：类全限定名 ───────────────────────────────────

    @Test
    void classFqnResolvesToTopLevelClassWithoutDecompiling() throws IOException {
        writeArchive(dir, FILE_UUID, archive);
        ProjectArchiveSession.LocatedClass located = locate("com.acme.top.TopService");
        assertNotNull(located);
        // 夹具里的 class 字节不是合法类文件：定位不依赖反编译，仍给出位置与指纹
        assertFalse(located.isJavaSource());
        assertFalse(located.isNestedArchive());
        assertEquals(TOP_CLASS, located.getSourceFile());
        assertEquals(sha256Prefix(archive.get(TOP_CLASS)), located.getSha256());
        assertNull(locate("com.acme.missing.NoSuch"));
    }

    @Test
    void classFqnResolvesToSourceAndInnerClassFallsBackToOuter() throws IOException {
        try (KnowledgeEvidenceResolver resolver = open()) {
            Resolution source = resolver.resolve("com.acme.mall.config.WebMvcConfig");
            assertEquals(Status.VERIFIED, source.getStatus());
            assertEquals(WEB_CONFIG, source.getSourceFile());
            assertEquals(sha256Prefix(archive.get(WEB_CONFIG)), source.getSha256());

            Resolution inner = resolver.resolve("com.acme.mall.auth.RoleGateInterceptor$Handler");
            assertEquals(Status.VERIFIED, inner.getStatus());
            assertEquals(ROLE_GATE, inner.getSourceFile());
        }
    }

    @Test
    void classFqnResolvesInsideNestedJar() throws IOException {
        try (KnowledgeEvidenceResolver resolver = open()) {
            Resolution nested = resolver.resolve("com.acme.lib.AuthFilter");
            assertEquals(Status.VERIFIED, nested.getStatus());
            assertEquals(NESTED_JAR + "!com/acme/lib/AuthFilter.class", nested.getSourceFile());
            assertEquals(sha256Prefix(bogusClass("filter")), nested.getSha256());

            // 内嵌归档里有独立的内部类文件：直接定位到它；没有独立文件时才回退外层类
            Resolution inner = resolver.resolve("com.acme.lib.Outer$Inner");
            assertEquals(NESTED_JAR + "!com/acme/lib/Outer$Inner.class", inner.getSourceFile());

            Resolution source = resolver.resolve("com.acme.lib.OnlySource");
            assertEquals(NESTED_JAR + "!com/acme/lib/OnlySource.java", source.getSourceFile());
        }
    }

    @Test
    void classFqnNotFoundAnywhere() throws IOException {
        try (KnowledgeEvidenceResolver resolver = open()) {
            assertEquals(Status.UNRESOLVED_CLASS, resolver.resolve("com.acme.missing.NoSuch").getStatus());
            assertEquals(Status.UNRESOLVED_CLASS, resolver.resolve("com.acme.lib.NotInJar").getStatus());
            assertEquals(Status.UNRESOLVED_CLASS, resolver.resolve("java.nio.file.Files").getStatus());
        }
    }

    // ── 第 5 步：裸类名 ───────────────────────────────────────

    @Test
    void simpleClassNameViaTopLevelIndex() throws IOException {
        try (KnowledgeEvidenceResolver resolver = open()) {
            Resolution unique = resolver.resolve("RoleGateInterceptor");
            assertEquals(Status.VERIFIED, unique.getStatus());
            assertEquals(ROLE_GATE, unique.getSourceFile());
            assertTrue(unique.getDetail().startsWith("类名索引"));

            assertEquals(TOP_CLASS, resolver.resolve("TopService").getSourceFile());
            // 同一个类的 .java 与 .class 分属源码目录与编译输出目录：不算重名
            assertEquals("src/main/java/com/acme/boot/Foo.java", resolver.resolve("Foo").getSourceFile());
            // 内部类写法回退外层类文件
            assertEquals(ROLE_GATE, resolver.resolve("RoleGateInterceptor$Handler").getSourceFile());

            Resolution ambiguous = resolver.resolve("Common");
            assertEquals(Status.AMBIGUOUS, ambiguous.getStatus());
            // 类名索引只覆盖顶层条目：内嵌 jar 里的类按裸类名找不到
            assertEquals(Status.UNRESOLVED_CLASS, resolver.resolve("AuthFilter").getStatus());
        }
    }

    // ── 第 6 步与其余 ─────────────────────────────────────────

    @Test
    void unresolvedAndEmptyRefs() throws IOException {
        try (KnowledgeEvidenceResolver resolver = open()) {
            assertEquals(Status.UNRESOLVED, resolver.resolve("docs/readme.md").getStatus());
            assertEquals(Status.UNRESOLVED, resolver.resolve("").getStatus());
            assertEquals(Status.UNRESOLVED, resolver.resolve(null).getStatus());
            assertEquals(Status.UNRESOLVED, resolver.resolve("   ").getStatus());
        }
    }

    // ── 事实级判定与处置码 ────────────────────────────────────

    @Test
    void factLevelDisposition() throws IOException {
        try (KnowledgeEvidenceResolver resolver = open()) {
            FactEvidence allClassMissing = resolver.resolveAll(Arrays.asList(
                    fact("com.acme.missing.A", "com.acme.lib.MissingToo"))).get(0);
            assertFalse(allClassMissing.isVerified());
            assertEquals(KnowledgeEvidenceResolver.FILTER_EVIDENCE_CLASS_NOT_FOUND, allClassMissing.rejectionCode());
            assertTrue(allClassMissing.detail().startsWith("证据 0/2 可定位"));

            FactEvidence mixed = resolver.resolveAll(Arrays.asList(
                    fact("docs/readme.md", "Common.java"))).get(0);
            assertEquals(KnowledgeEvidenceResolver.FILTER_EVIDENCE_UNRESOLVED, mixed.rejectionCode());

            FactEvidence oneVerified = resolver.resolveAll(Arrays.asList(
                    fact("docs/readme.md", "com.acme.top.TopService", "no/such/File.java"))).get(0);
            assertTrue(oneVerified.isVerified());
            assertNull(oneVerified.rejectionCode());
            assertEquals(1, oneVerified.verifiedCount());
            assertEquals(3, oneVerified.getEvidences().size());
            // 至少一条可定位即通过：sourceFile / fileHash 取首条可定位证据
            assertEquals(TOP_CLASS, oneVerified.firstVerified().getSourceFile());
            assertTrue(oneVerified.detail().startsWith("证据 1/3 可定位"));
        }
    }

    @Test
    void classLookupsAreBatchedAndCachedPerRun() throws IOException {
        writeArchive(dir, FILE_UUID, archive);
        // 内嵌归档的类查找没有索引：同一轮内每个类名只查一次
        ProjectArchiveSession session = Mockito.spy(ProjectArchiveSession.open(dir.toString(), FILE_UUID, null));
        try (KnowledgeEvidenceResolver resolver = new KnowledgeEvidenceResolver(session)) {
            List<KnowledgeDistillAnswer.DistillFact> facts = Arrays.asList(
                    fact("com.acme.lib.AuthFilter", "com.acme.missing.A"),
                    fact("com.acme.missing.A", "com.acme.lib.Outer$Inner"),
                    fact("com.acme.lib.AuthFilter"));
            List<FactEvidence> resolved = resolver.resolveAll(facts);
            // 全部类名合并成一次定位
            Mockito.verify(session, times(1)).locateClassSources(anyCollection());
            assertEquals(1, resolved.get(0).verifiedCount());
            assertEquals(1, resolved.get(1).verifiedCount());
            assertEquals(Status.VERIFIED, resolved.get(2).getEvidences().get(0).getStatus());
            assertEquals(Status.UNRESOLVED_CLASS, resolver.resolve("com.acme.missing.A").getStatus());
            Mockito.verify(session, times(1)).locateClassSources(anyCollection());
        }
    }

    @Test
    void entryFingerprintWorksForTopLevelAndNestedLocators() throws IOException {
        try (KnowledgeEvidenceResolver resolver = open()) {
            assertEquals(sha256Prefix(archive.get("pom.xml")), resolver.fingerprintOf("pom.xml"));
            assertEquals(sha256Prefix(bogusClass("outer")),
                    resolver.fingerprintOf(NESTED_JAR + "!com/acme/lib/Outer.class"));
            assertNull(resolver.fingerprintOf(NESTED_JAR + "!com/acme/lib/Missing.class"));
            assertNull(resolver.fingerprintOf("no/such/entry.java"));
        }
    }

    @Test
    void evidenceRefsJsonIsResolvedInOrder() throws IOException {
        try (KnowledgeEvidenceResolver resolver = open()) {
            List<Resolution> resolutions = resolver.resolveEvidenceRefsJson(
                    "[{\"file\":\"com.acme.top.TopService\",\"line\":0},{\"file\":\"docs/readme.md\",\"line\":5}]");
            assertEquals(2, resolutions.size());
            assertEquals(Status.VERIFIED, resolutions.get(0).getStatus());
            assertEquals(Status.UNRESOLVED, resolutions.get(1).getStatus());
            assertTrue(resolver.resolveEvidenceRefsJson("not-json").isEmpty());
        }
    }

    @Test
    void fingerprintOfLargeEntryUsesFirst512Kb() throws IOException {
        byte[] big = new byte[600 * 1024];
        for (int i = 0; i < big.length; i++) {
            big[i] = (byte) (i * 31);
        }
        Map<String, byte[]> archive = entries();
        archive.put("com/big/Fat.class", big);
        writeArchive(dir, "big-artifact", archive);
        try (KnowledgeEvidenceResolver resolver = KnowledgeEvidenceResolver.open(dir.toString(), "big-artifact")) {
            assertEquals(sha256Prefix(big), resolver.resolve("com.big.Fat").getSha256());
        }
    }

    @Test
    void unavailableArtifactNeverPasses() throws IOException {
        try (KnowledgeEvidenceResolver resolver = KnowledgeEvidenceResolver.open(dir.toString(), "no-such-artifact")) {
            assertFalse(resolver.isAvailable());
            assertEquals(Status.UNRESOLVED, resolver.resolve(WEB_CONFIG).getStatus());
            assertNull(resolver.fingerprintOf(WEB_CONFIG));
        }
        try (KnowledgeEvidenceResolver resolver = KnowledgeEvidenceResolver.open(dir.toString(), null)) {
            assertFalse(resolver.isAvailable());
        }
        // 目录制品不是可读的归档会话：同样按不可用处理
        Files.createDirectories(dir.resolve("plain-dir"));
        try (KnowledgeEvidenceResolver resolver = KnowledgeEvidenceResolver.open(dir.toString(), "plain-dir")) {
            assertFalse(resolver.isAvailable());
        }
    }

    @Test
    void closingTheResolverClosesItsOwnSession() throws IOException {
        // 每次蒸馏只开一个会话、用完即关：类查找持有会话锁，不关会阻塞同一制品上的其他归档读取
        writeArchive(dir, FILE_UUID, archive);
        ProjectArchiveSession session = Mockito.spy(ProjectArchiveSession.open(dir.toString(), FILE_UUID, null));
        KnowledgeEvidenceResolver resolver = new KnowledgeEvidenceResolver(session);
        assertEquals(Status.VERIFIED, resolver.resolve(WEB_CONFIG).getStatus());
        resolver.close();
        Mockito.verify(session, times(1)).close();
        // 没有会话的解析器（制品打不开）：关闭是空操作，不抛异常
        new KnowledgeEvidenceResolver(null).close();
    }

    private ProjectArchiveSession.LocatedClass locate(String hint) {
        ProjectArchiveSession.LocatedClass located;
        try (ProjectArchiveSession session = ProjectArchiveSession.open(dir.toString(), FILE_UUID, null)) {
            located = session.locateClassSource(hint);
        }
        return located;
    }

    private static KnowledgeDistillAnswer.DistillFact fact(String... files) {
        KnowledgeDistillAnswer.DistillFact fact = new KnowledgeDistillAnswer.DistillFact();
        fact.setTitle("t");
        fact.setContent("c");
        List<KnowledgeDistillAnswer.EvidenceRef> evidence = new ArrayList<KnowledgeDistillAnswer.EvidenceRef>();
        for (String file : files) {
            KnowledgeDistillAnswer.EvidenceRef ref = new KnowledgeDistillAnswer.EvidenceRef();
            ref.setFile(file);
            ref.setLine(0);
            evidence.add(ref);
        }
        fact.setEvidence(evidence);
        return fact;
    }
}
