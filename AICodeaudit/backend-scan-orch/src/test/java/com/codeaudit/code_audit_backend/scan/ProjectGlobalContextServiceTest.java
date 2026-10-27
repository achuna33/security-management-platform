package com.codeaudit.code_audit_backend.scan;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** TODO-176/177：框架配置入口（web.xml / struts.xml）随项目全局上下文采集。 */
class ProjectGlobalContextServiceTest {

    @TempDir
    Path tempDir;

    private static final String WEB_XML = "<web-app>"
            + "<servlet><servlet-name>admin</servlet-name>"
            + "<servlet-class>com.lab.AdminServlet</servlet-class></servlet>"
            + "<servlet-mapping><servlet-name>admin</servlet-name>"
            + "<url-pattern>/admin/*</url-pattern></servlet-mapping>"
            + "</web-app>";

    private static final String STRUTS_XML = "<struts>"
            + "<package name=\"d\" namespace=\"/u\" extends=\"struts-default\">"
            + "<action name=\"ping\" class=\"com.lab.PingAction\"/>"
            + "</package></struts>";

    @Test
    @SuppressWarnings("unchecked")
    void directoryArtifactCollectsFrameworkConfigEntries() {
        Path webInf = tempDir.resolve("WEB-INF");
        try {
            Files.createDirectories(webInf);
            Files.write(webInf.resolve("web.xml"), WEB_XML.getBytes(StandardCharsets.UTF_8));
            Files.write(webInf.resolve("struts.xml"), STRUTS_XML.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        ProjectGlobalContextService service = new ProjectGlobalContextService(new JdbcTemplate(), new ObjectMapper());
        Map<String, Object> context = service.collectAndPersist(1L, 2L, tempDir);
        assertTrue(((java.util.Set<String>) context.get("frameworks")).contains("struts2"));
        assertTrue(((java.util.Set<String>) context.get("frameworks")).contains("servlet"));
        assertEquals(Integer.valueOf(2), ((Number) context.get("frameworkConfigEntryCount")).intValue());
        List<Map<String, String>> entries = (List<Map<String, String>>) context.get("frameworkConfigEntries");
        assertEquals(2, entries.size());
        assertTrue(entries.get(0).containsKey("route"));
        assertTrue(((java.util.Set<String>) context.get("frameworkHints")).contains("web.xml"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void zipArtifactCollectsFrameworkConfigEntries() throws Exception {
        Path zip = tempDir.resolve("app.war");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip))) {
            putEntry(out, "WEB-INF/web.xml", WEB_XML);
            putEntry(out, "WEB-INF/classes/struts.xml", STRUTS_XML);
        }
        ProjectGlobalContextService service = new ProjectGlobalContextService(new JdbcTemplate(), new ObjectMapper());
        Map<String, Object> context = service.collectAndPersist(1L, 3L, zip);
        List<Map<String, String>> entries = (List<Map<String, String>>) context.get("frameworkConfigEntries");
        assertEquals(2, entries.size());
        assertEquals("com.lab.PingAction", entries.get(1).get("className"));
        assertEquals("/u/ping", entries.get(1).get("route"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void legacySpringXmlAndDubboEntriesCollected() throws Exception {
        // J04-1：老 Spring MVC（*-servlet.xml + SimpleUrlHandlerMapping）与 Dubbo XML 声明
        String servletXml = "<beans xmlns=\"http://www.springframework.org/schema/beans\">\n"
                + "  <bean id=\"adminController\" class=\"com.lab.old.AdminController\"/>\n"
                + "  <bean id=\"userServiceImpl\" class=\"com.lab.rpc.UserServiceImpl\"/>\n"
                + "  <bean class=\"org.springframework.web.servlet.handler.SimpleUrlHandlerMapping\">\n"
                + "    <property name=\"mappings\"><props>"
                + "<prop key=\"/admin\">adminController</prop></props></property>\n"
                + "  </bean>\n"
                + "  <dubbo:service xmlns:dubbo=\"http://dubbo.apache.org/schema/dubbo\""
                + " interface=\"com.lab.api.UserService\" ref=\"userServiceImpl\"/>\n"
                + "</beans>";
        Path zip = tempDir.resolve("legacy.war");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip))) {
            putEntry(out, "WEB-INF/app-servlet.xml", servletXml);
        }
        ProjectGlobalContextService service = new ProjectGlobalContextService(new JdbcTemplate(), new ObjectMapper());
        Map<String, Object> context = service.collectAndPersist(1L, 4L, zip);
        java.util.Set<String> frameworks = (java.util.Set<String>) context.get("frameworks");
        assertTrue(frameworks.contains("spring-xml"), "frameworks=" + frameworks);
        assertTrue(frameworks.contains("dubbo-xml"), "frameworks=" + frameworks);
        List<Map<String, String>> entries = (List<Map<String, String>>) context.get("frameworkConfigEntries");
        assertTrue(entries.stream().anyMatch(e -> "/admin".equals(e.get("route"))
                        && "com.lab.old.AdminController".equals(e.get("className"))),
                "mapping 路由应登记: " + entries);
        assertTrue(entries.stream().anyMatch(e -> "com.lab.api.UserService".equals(e.get("route"))
                        && "com.lab.rpc.UserServiceImpl".equals(e.get("className"))),
                "dubbo 服务实现应登记: " + entries);
    }

    @Test
    @SuppressWarnings("unchecked")
    void arbitraryNamedDubboProviderXmlCollectedByContentSniffing() {
        // 真实工程 dubbo 配置常命名为 provider.xml / spring-*.xml——文件名白名单覆盖不到，靠内容标记嗅探
        String providerXml = "<beans xmlns:dubbo=\"http://dubbo.apache.org/schema/dubbo\">\n"
                + "  <bean id=\"demoServiceImpl\" class=\"org.apache.dubbo.samples.DemoServiceImpl\"/>\n"
                + "  <dubbo:service interface=\"org.apache.dubbo.samples.DemoService\""
                + " ref=\"demoServiceImpl\"/>\n"
                + "</beans>";
        Path zip = tempDir.resolve("dubbo-xml.zip");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(zip))) {
            putEntry(out, "src/main/resources/spring/simplified-provider.xml", providerXml);
            putEntry(out, "src/main/resources/log4j2.xml",
                    "<Configuration status=\"WARN\"><Appenders/></Configuration>");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        ProjectGlobalContextService service = new ProjectGlobalContextService(new JdbcTemplate(), new ObjectMapper());
        Map<String, Object> context = service.collectAndPersist(9L, 9L, zip);
        assertTrue(((java.util.Set<String>) context.get("frameworks")).contains("dubbo-xml"),
                "frameworks=" + context.get("frameworks"));
        java.util.Set<String> hints = (java.util.Set<String>) context.get("frameworkHints");
        assertTrue(hints.contains("simplified-provider.xml"), "hints=" + hints);
        assertTrue(!hints.contains("log4j2.xml"), "无标记的常规 XML 不得进 hints: " + hints);
        List<Map<String, String>> entries = (List<Map<String, String>>) context.get("frameworkConfigEntries");
        assertTrue(entries.stream().anyMatch(e -> "org.apache.dubbo.samples.DemoServiceImpl".equals(e.get("className"))
                        && "org.apache.dubbo.samples.DemoService".equals(e.get("route"))),
                "dubbo 实现与接口应登记: " + entries);
    }

    private static void putEntry(OutputStream out, String name, String content) throws Exception {
        ((ZipOutputStream) out).putNextEntry(new ZipEntry(name));
        out.write(content.getBytes(StandardCharsets.UTF_8));
        ((ZipOutputStream) out).closeEntry();
    }
}
