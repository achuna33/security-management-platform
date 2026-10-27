package com.codeaudit.code_audit_backend.scan.config;

import com.codeaudit.code_audit_backend.scan.config.FrameworkConfigEntryRegistry.ConfigEntry;
import com.codeaudit.code_audit_backend.scan.config.FrameworkConfigEntryRegistry.EntryKind;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** TODO-176/177：web.xml / struts.xml 配置入口解析回归。 */
class FrameworkConfigEntryParserTest {

    @Test
    void strutsXmlActionsExtractedWithNamespaceAndMethod() {
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<!DOCTYPE struts PUBLIC \"-//Apache Software Foundation//DTD Struts Configuration 2.3//EN\""
                + " \"http://struts.apache.org/dtds/struts-2.3.dtd\">\n"
                + "<struts>\n"
                + "  <package name=\"default\" namespace=\"/user\" extends=\"struts-default\">\n"
                + "    <action name=\"ping\" class=\"com.lab.action.PingAction\" method=\"run\">\n"
                + "      <result name=\"success\">/ok.jsp</result>\n"
                + "    </action>\n"
                + "    <action name=\"list\" class=\"com.lab.action.ListAction\"/>\n"
                + "    <action name=\"noClass\"/>\n"
                + "  </package>\n"
                + "  <package name=\"root\" namespace=\"/\" extends=\"struts-default\">\n"
                + "    <action name=\"*\" class=\"com.lab.action.WildcardAction\" method=\"{1}\">\n"
                + "      <result>/w.jsp</result>\n"
                + "    </action>\n"
                + "  </package>\n"
                + "  <include file=\"struts-extra.xml\"/>\n"
                + "</struts>";

        StrutsXmlEntryParser.ParseResult result = new StrutsXmlEntryParser().parse(xml);
        List<ConfigEntry> entries = result.getEntries();
        assertEquals(3, entries.size());
        ConfigEntry ping = entries.get(0);
        assertEquals(EntryKind.ACTION, ping.getKind());
        assertEquals("com.lab.action.PingAction", ping.getClassName());
        assertEquals("run", ping.getMethodName());
        assertEquals("/user/ping", ping.getRoute());
        ConfigEntry list = entries.get(1);
        assertEquals("com.lab.action.ListAction", list.getClassName());
        assertNull(list.getMethodName());
        assertEquals("/user/list", list.getRoute());
        assertEquals("/*", entries.get(2).getRoute());
        assertEquals(1, result.getIncludeFiles().size());
        assertEquals("struts-extra.xml", result.getIncludeFiles().get(0));
    }

    @Test
    void strutsXmlInvalidContentReturnsEmpty() {
        StrutsXmlEntryParser.ParseResult result = new StrutsXmlEntryParser().parse("not xml at all <<<");
        assertTrue(result.getEntries().isEmpty());
        assertTrue(result.getIncludeFiles().isEmpty());
        StrutsXmlEntryParser.ParseResult empty = new StrutsXmlEntryParser().parse("");
        assertTrue(empty.getEntries().isEmpty());
    }

    @Test
    void webXmlServletsFiltersListenersWithRoutes() {
        String xml = "<web-app xmlns=\"http://xmlns.jcp.org/xml/ns/javaee\" version=\"3.1\">\n"
                + "  <servlet>\n"
                + "    <servlet-name>adminServlet</servlet-name>\n"
                + "    <servlet-class>com.lab.servlet.AdminServlet</servlet-class>\n"
                + "  </servlet>\n"
                + "  <servlet-mapping>\n"
                + "    <servlet-name>adminServlet</servlet-name>\n"
                + "    <url-pattern>/admin/*</url-pattern>\n"
                + "  </servlet-mapping>\n"
                + "  <filter>\n"
                + "    <filter-name>authFilter</filter-name>\n"
                + "    <filter-class>com.lab.filter.AuthFilter</filter-class>\n"
                + "  </filter>\n"
                + "  <filter-mapping>\n"
                + "    <filter-name>authFilter</filter-name>\n"
                + "    <url-pattern>/api/*</url-pattern>\n"
                + "  </filter-mapping>\n"
                + "  <listener>\n"
                + "    <listener-class>com.lab.listener.BootListener</listener-class>\n"
                + "  </listener>\n"
                + "</web-app>";

        List<ConfigEntry> entries = new WebXmlEntryParser().parse(xml);
        assertEquals(3, entries.size());
        ConfigEntry servlet = entries.get(0);
        assertEquals(EntryKind.SERVLET, servlet.getKind());
        assertEquals("com.lab.servlet.AdminServlet", servlet.getClassName());
        assertEquals("/admin/*", servlet.getRoute());
        assertEquals(EntryKind.FILTER, entries.get(1).getKind());
        assertEquals("/api/*", entries.get(1).getRoute());
        assertEquals(EntryKind.LISTENER, entries.get(2).getKind());
        assertNull(entries.get(2).getRoute());
    }

    @Test
    void registryLookupByFqnAndSimpleName() {
        FrameworkConfigEntryRegistry registry = FrameworkConfigEntryRegistry.builder()
                .addAll(new StrutsXmlEntryParser().parse(
                        "<struts><package name=\"d\" namespace=\"/n\" extends=\"struts-default\">"
                                + "<action name=\"a\" class=\"com.lab.PingAction\"/></package></struts>")
                        .getEntries())
                .add(new ConfigEntry(EntryKind.SERVLET, "com.lab.servlet.AdminServlet", null, "/admin/*"))
                .build();
        assertEquals(2, registry.size());
        assertTrue(registry.isRegisteredClass("com.lab.PingAction"));
        assertTrue(registry.isRegisteredClass("PingAction"));
        assertTrue(registry.isRegisteredClass("com.lab.servlet.AdminServlet"));
        assertTrue(!registry.isRegisteredClass("com.lab.Unknown"));
        assertEquals(1, registry.entriesForClass("PingAction").size());
        assertEquals("/n/a", registry.entriesForClass("PingAction").get(0).getRoute());
        assertEquals("execute", defaultActionMethod(registry.entriesForClass("PingAction").get(0)));
        assertTrue(registry.frameworks().contains("struts2"));
        assertTrue(registry.frameworks().contains("servlet"));
    }

    private static String defaultActionMethod(ConfigEntry entry) {
        return entry.getMethodName() != null ? entry.getMethodName() : "execute";
    }

    // ---- J04-1：老 Spring MVC / Dubbo XML 声明式入口 ----

    @Test
    void springMvcXmlHandlerMappingsAndControllerBeansExtracted() {
        String xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<beans xmlns=\"http://www.springframework.org/schema/beans\"\n"
                + "       xmlns:mvc=\"http://www.springframework.org/schema/mvc\">\n"
                + "  <bean id=\"adminController\" class=\"com.lab.old.AdminController\"/>\n"
                + "  <bean id=\"userService\" class=\"com.lab.old.UserService\"/>\n"
                + "  <bean class=\"org.springframework.web.servlet.handler.SimpleUrlHandlerMapping\">\n"
                + "    <property name=\"mappings\">\n"
                + "      <props>\n"
                + "        <prop key=\"/admin\">adminController</prop>\n"
                + "      </props>\n"
                + "    </property>\n"
                + "  </bean>\n"
                + "  <mvc:view-controller path=\"/login\"/>\n"
                + "</beans>";

        List<ConfigEntry> entries = new SpringXmlEntryParser().parse(xml);
        // mapping 路由 + *Controller bean + view-controller 路由
        ConfigEntry mapped = find(entries, "com.lab.old.AdminController");
        assertEquals(EntryKind.SPRING_XML, mapped.getKind());
        assertEquals("/admin", mapped.getRoute());
        assertTrue(entries.stream().anyMatch(e -> "/login".equals(e.getRoute())),
                "view-controller 路由应登记: " + entries);
        assertTrue(entries.stream().noneMatch(e -> "com.lab.old.UserService".equals(e.getClassName())),
                "非控制器 bean 不登记: " + entries);
    }

    @Test
    void dubboXmlServiceImplBeansExtracted() {
        String xml = "<beans xmlns:dubbo=\"http://dubbo.apache.org/schema/dubbo\">\n"
                + "  <bean id=\"userServiceImpl\" class=\"com.lab.rpc.UserServiceImpl\"/>\n"
                + "  <dubbo:service interface=\"com.lab.api.UserService\" ref=\"userServiceImpl\"/>\n"
                + "</beans>";

        List<ConfigEntry> entries = new SpringXmlEntryParser().parse(xml);
        ConfigEntry service = find(entries, "com.lab.rpc.UserServiceImpl");
        assertEquals(EntryKind.DUBBO_SERVICE, service.getKind());
        assertEquals("com.lab.api.UserService", service.getRoute());
    }

    @Test
    void nonSpringXmlReturnsEmpty() {
        assertTrue(new SpringXmlEntryParser().parse("<configuration><appender/></configuration>").isEmpty());
        assertTrue(new SpringXmlEntryParser().parse("broken <<<").isEmpty());
    }

    @Test
    void registryExposesSpringXmlAndDubboFrameworks() {
        FrameworkConfigEntryRegistry registry = FrameworkConfigEntryRegistry.builder()
                .add(new ConfigEntry(EntryKind.SPRING_XML, "com.lab.old.AdminController", null, "/admin"))
                .add(new ConfigEntry(EntryKind.DUBBO_SERVICE, "com.lab.rpc.UserServiceImpl", null, "com.lab.api.UserService"))
                .build();
        assertTrue(registry.frameworks().contains("spring-xml"));
        assertTrue(registry.frameworks().contains("dubbo-xml"));
        assertTrue(registry.isRegisteredClass("AdminController"));
    }

    private static ConfigEntry find(List<ConfigEntry> entries, String className) {
        for (ConfigEntry entry : entries) {
            if (className.equals(entry.getClassName())) {
                return entry;
            }
        }
        throw new AssertionError("未找到类 " + className + " 的入口: " + entries);
    }
}
