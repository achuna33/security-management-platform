package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MavenPomParserTest {

    private final MavenPomParser parser = new MavenPomParser();

    @Test
    void parse_extractsDirectDependencyWithVersion() {
        String pom = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<dependencies>"
                + "<dependency>"
                + "<groupId>org.apache.logging.log4j</groupId>"
                + "<artifactId>log4j-core</artifactId>"
                + "<version>2.14.1</version>"
                + "</dependency>"
                + "</dependencies>"
                + "</project>";
        List<ResolvedDependency> deps = parser.parse(pom.getBytes(StandardCharsets.UTF_8), "pom.xml");
        assertEquals(1, deps.size());
        assertEquals("org.apache.logging.log4j:log4j-core", deps.get(0).getPackageName());
        assertEquals("2.14.1", deps.get(0).getVersion());
        assertTrue(deps.get(0).isVersionResolved());
        assertEquals("manifest", deps.get(0).getResolutionSource());
    }

    @Test
    void parse_marksUnresolvedPropertyVersion() {
        String pom = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<properties><project.version>1.2.3</project.version></properties>"
                + "<dependencies>"
                + "<dependency>"
                + "<groupId>com.example</groupId>"
                + "<artifactId>demo</artifactId>"
                + "<version>${project.version}</version>"
                + "</dependency>"
                + "</dependencies>"
                + "</project>";
        List<ResolvedDependency> deps = parser.parse(pom.getBytes(StandardCharsets.UTF_8), "pom.xml");
        assertEquals(1, deps.size());
        assertEquals("1.2.3", deps.get(0).getVersion());
        assertTrue(deps.get(0).isVersionResolved());
    }

    @Test
    void parse_inheritsVersionFromParentDependencyManagement(@TempDir Path root) throws Exception {
        String parent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<dependencyManagement>"
                + "<dependencies>"
                + "<dependency>"
                + "<groupId>org.apache.logging.log4j</groupId>"
                + "<artifactId>log4j-core</artifactId>"
                + "<version>2.17.2</version>"
                + "</dependency>"
                + "</dependencies>"
                + "</dependencyManagement>"
                + "</project>";
        Files.createDirectories(root.resolve("module"));
        Files.write(root.resolve("pom.xml"), parent.getBytes(StandardCharsets.UTF_8));

        String child = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<parent>"
                + "<groupId>com.example</groupId>"
                + "<artifactId>parent</artifactId>"
                + "<version>1.0.0</version>"
                + "<relativePath>../pom.xml</relativePath>"
                + "</parent>"
                + "<dependencies>"
                + "<dependency>"
                + "<groupId>org.apache.logging.log4j</groupId>"
                + "<artifactId>log4j-core</artifactId>"
                + "</dependency>"
                + "</dependencies>"
                + "</project>";
        List<ResolvedDependency> deps = parser.parse(
                child.getBytes(StandardCharsets.UTF_8), "module/pom.xml", root);
        assertEquals(1, deps.size());
        assertEquals("2.17.2", deps.get(0).getVersion());
        assertTrue(deps.get(0).isVersionResolved());
        // 版本由父 POM dependencyManagement 补全 → 标注 bom（对话/SCA 区分版本口径）
        assertEquals("bom", deps.get(0).getResolutionSource());
    }

    @Test
    void parse_inheritsVersionFromGrandparent(@TempDir Path root) throws Exception {
        String grandparent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<dependencyManagement><dependencies>"
                + "<dependency>"
                + "<groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version>"
                + "</dependency>"
                + "</dependencies></dependencyManagement>"
                + "</project>";
        Files.write(root.resolve("pom.xml"), grandparent.getBytes(StandardCharsets.UTF_8));

        Files.createDirectories(root.resolve("mid"));
        String mid = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<parent>"
                + "<groupId>com.example</groupId><artifactId>grand</artifactId><version>1.0.0</version>"
                + "<relativePath>../pom.xml</relativePath>"
                + "</parent>"
                + "</project>";
        Files.write(root.resolve("mid/pom.xml"), mid.getBytes(StandardCharsets.UTF_8));

        Files.createDirectories(root.resolve("mid/app"));
        String app = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<parent>"
                + "<groupId>com.example</groupId><artifactId>mid</artifactId><version>1.0.0</version>"
                + "<relativePath>../pom.xml</relativePath>"
                + "</parent>"
                + "<dependencies><dependency>"
                + "<groupId>junit</groupId><artifactId>junit</artifactId>"
                + "</dependency></dependencies>"
                + "</project>";
        List<ResolvedDependency> deps = parser.parse(
                app.getBytes(StandardCharsets.UTF_8), "mid/app/pom.xml", root);
        assertEquals(1, deps.size());
        assertEquals("4.13.2", deps.get(0).getVersion());
    }

    @Test
    void parse_importsLocalBom(@TempDir Path root) throws Exception {
        String bom = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<dependencyManagement><dependencies>"
                + "<dependency>"
                + "<groupId>com.example</groupId><artifactId>lib-a</artifactId><version>1.0.0</version>"
                + "</dependency>"
                + "</dependencies></dependencyManagement>"
                + "</project>";
        Path bomPath = root.resolve("com/example/bom/1.0.0/bom-1.0.0.pom");
        Files.createDirectories(bomPath.getParent());
        Files.write(bomPath, bom.getBytes(StandardCharsets.UTF_8));

        String project = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<dependencyManagement><dependencies>"
                + "<dependency>"
                + "<groupId>com.example</groupId><artifactId>bom</artifactId><version>1.0.0</version>"
                + "<type>pom</type><scope>import</scope>"
                + "</dependency>"
                + "</dependencies></dependencyManagement>"
                + "<dependencies><dependency>"
                + "<groupId>com.example</groupId><artifactId>lib-a</artifactId>"
                + "</dependency></dependencies>"
                + "</project>";
        List<ResolvedDependency> deps = parser.parse(
                project.getBytes(StandardCharsets.UTF_8), "pom.xml", root);
        assertEquals(1, deps.size());
        assertEquals("1.0.0", deps.get(0).getVersion());
    }

    @Test
    void parse_resolvesParentFromRepositoryLayout(@TempDir Path root) throws Exception {
        String parent = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<dependencyManagement><dependencies>"
                + "<dependency>"
                + "<groupId>com.example</groupId><artifactId>shared-lib</artifactId><version>2.0.0</version>"
                + "</dependency>"
                + "</dependencies></dependencyManagement>"
                + "</project>";
        Path parentPom = root.resolve("com/example/parent/1.0.0/parent-1.0.0.pom");
        Files.createDirectories(parentPom.getParent());
        Files.write(parentPom, parent.getBytes(StandardCharsets.UTF_8));

        String child = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<parent>"
                + "<groupId>com.example</groupId><artifactId>parent</artifactId><version>1.0.0</version>"
                + "<relativePath/>"
                + "</parent>"
                + "<dependencies><dependency>"
                + "<groupId>com.example</groupId><artifactId>shared-lib</artifactId>"
                + "</dependency></dependencies>"
                + "</project>";
        List<ResolvedDependency> deps = parser.parse(
                child.getBytes(StandardCharsets.UTF_8), "app/pom.xml", root);
        assertEquals(1, deps.size());
        assertEquals("2.0.0", deps.get(0).getVersion());
    }
}
