package com.codeaudit.code_audit_backend.scan.inventory;

import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;

/** 控制面入口提取（基准评测 v2 驱动，2026-10-31）——SecurityConfig/Filter/DubboProvider 应进入口清单。 */
class ControlPlaneEntryExtractorTest {

    @Test
    void securityConfigWithPermitAllExtractedAsControlPlane() {
        String src = "package com.test;\n"
            + "import org.springframework.context.annotation.Bean;\n"
            + "import org.springframework.context.annotation.Configuration;\n"
            + "import org.springframework.security.config.annotation.web.builders.HttpSecurity;\n"
            + "import org.springframework.security.web.SecurityFilterChain;\n\n"
            + "@Configuration\n"
            + "public class SecurityConfig {\n"
            + "    @Bean\n"
            + "    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {\n"
            + "        http.authorizeRequests().antMatchers(\"/public/**\").permitAll();\n"
            + "        return http.build();\n"
            + "    }\n"
            + "}\n";
        List<EntryRecord> entries = AnnotationRouteEntryExtractor.extract(src, "config/SecurityConfig.java");
        assertTrue(entries.stream().anyMatch(e ->
            "control-plane".equals(e.getFramework()) && e.getClassName().equals("SecurityConfig")),
            "SecurityConfig 应提取为控制面入口: " + entries.size());
    }

    @Test
    void filterImplementationExtractedAsControlPlane() {
        String src = "package com.test;\n"
            + "import javax.ws.rs.container.ContainerRequestContext;\n"
            + "import javax.ws.rs.container.ContainerRequestFilter;\n"
            + "import java.io.IOException;\n\n"
            + "public class RoleFilter implements ContainerRequestFilter {\n"
            + "    @Override\n"
            + "    public void filter(ContainerRequestContext ctx) throws IOException {\n"
            + "        // only intercepts GET\n"
            + "    }\n"
            + "}\n";
        List<EntryRecord> entries = AnnotationRouteEntryExtractor.extract(src, "filter/RoleFilter.java");
        assertTrue(entries.stream().anyMatch(e -> "control-plane".equals(e.getFramework())),
            "Filter 实现应提取为控制面入口");
    }

    @Test
    void dubboProviderExtractedAsControlPlane() {
        String src = "package com.test;\n"
            + "import org.apache.dubbo.config.annotation.DubboService;\n\n"
            + "@DubboService(interfaceClass = MyFacade.class)\n"
            + "public class MyProvider implements MyFacade {\n"
            + "    public String query(Long id, String role) { return \"data\"; }\n"
            + "}\n";
        List<EntryRecord> entries = AnnotationRouteEntryExtractor.extract(src, "rpc/MyProvider.java");
        assertTrue(entries.stream().anyMatch(e -> "control-plane".equals(e.getFramework())),
            "DubboProvider 应提取为控制面入口");
    }

    @Test
    void regularControllerNotControlPlane() {
        String src = "package com.test;\n"
            + "import org.springframework.web.bind.annotation.GetMapping;\n"
            + "import org.springframework.web.bind.annotation.RestController;\n\n"
            + "@RestController\n"
            + "public class MyController {\n"
            + "    @GetMapping(\"/hello\")\n"
            + "    public String hello() { return \"hi\"; }\n"
            + "}\n";
        List<EntryRecord> entries = AnnotationRouteEntryExtractor.extract(src, "ctrl/MyController.java");
        assertFalse(entries.stream().anyMatch(e -> "control-plane".equals(e.getFramework())),
            "普通 Controller 不应标为控制面");
        assertTrue(entries.stream().anyMatch(e -> "spring-mvc".equals(e.getFramework())),
            "普通 Controller 仍应按注解路由提取");
    }
}
