package com.codeaudit.code_audit_backend.audit.detector;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 漏洞台账基准回测：以 Vul 靶场（com.example.vuln）真实代码形态为样例，
 * 验证访问控制语义检测器的命中与抗误报。
 */
class JavaWebAccessControlDetectorTest {

    private final JavaWebAccessControlDetector detector = new JavaWebAccessControlDetector();

    private static final String ROLE_TRUST_CONTROLLER = String.join("\n",
            "@RestController",
            "public class AuthBypassController {",
            "    @GetMapping(\"/admin-access\")",
            "    public String adminAccess(@RequestParam String role) {",
            "        if (role.equals(\"admin\")) {",
            "            return \"Welcome admin!\";",
            "        }",
            "        return \"Access denied\";",
            "    }",
            "}");

    private static final String IDOR_CONTROLLER = String.join("\n",
            "@RestController",
            "public class InsecureDirectObjectController {",
            "    @GetMapping(\"/user/{id}\")",
            "    public User getUserById(@PathVariable Long id) {",
            "        return userService.getUserById(id);",
            "    }",
            "}");

    private static final String SENSITIVE_DATA_CONTROLLER = String.join("\n",
            "@RestController",
            "public class SensitiveDataController {",
            "    @GetMapping(\"/all-users\")",
            "    public List<User> getAllUsers() {",
            "        return userService.getAllUsers();",
            "    }",
            "}");

    private static final String SESSION_FIXATION_CONTROLLER = String.join("\n",
            "@RestController",
            "public class SessionManagementController {",
            "    @PostMapping(\"/login\")",
            "    public String login(HttpSession session, @RequestParam String username, @RequestParam String password) {",
            "        session.setAttribute(\"username\", username);",
            "        return \"Logged in\";",
            "    }",
            "}");

    private static final String WEAK_PASSWORD_CONTROLLER = String.join("\n",
            "@RestController",
            "public class AuthBypassController {",
            "    @PostMapping(\"/login-weak\")",
            "    public String loginWeak(@RequestParam String username, @RequestParam String password) {",
            "        String storedPassword = users.get(username);",
            "        if (storedPassword != null && storedPassword.equals(password)) {",
            "            return \"Login successful\";",
            "        }",
            "        return \"Login failed\";",
            "    }",
            "}");

    private static final String ERROR_LEAK_CONTROLLER = String.join("\n",
            "@RestController",
            "public class ExpressionInjectionController {",
            "    @GetMapping(\"/spel\")",
            "    public String spelInjection(@RequestParam String expression) {",
            "        try {",
            "            return parser.parseExpression(expression).getValue().toString();",
            "        } catch (Exception e) {",
            "            return \"SpEL Error: \" + e.getMessage();",
            "        }",
            "    }",
            "}");

    /** 已修复对照组：BCrypt 校验 + 会话重建 + @PreAuthorize 均不应告警。 */
    private static final String FIXED_CONTROLLER = String.join("\n",
            "@RestController",
            "public class SecureController {",
            "    @PostMapping(\"/login\")",
            "    public String login(HttpServletRequest request, @RequestParam String username, @RequestParam String password) {",
            "        if (!passwordEncoder.matches(password, loadHash(username))) {",
            "            return \"denied\";",
            "        }",
            "        HttpSession old = request.getSession();",
            "        old.invalidate();",
            "        HttpSession session = request.getSession(true);",
            "        session.setAttribute(\"username\", username);",
            "        return \"ok\";",
            "    }",
            "",
            "    @PreAuthorize(\"hasRole('ADMIN')\")",
            "    @GetMapping(\"/admin/dashboard\")",
            "    public String adminDashboard() {",
            "        return \"dashboard\";",
            "    }",
            "}");

    @Test
    void detectsRoleParamTrust() {
        List<VulnerabilityDTO> findings = detector.detect(ROLE_TRUST_CONTROLLER, "java", "AuthBypassController.java");
        assertTrue(findings.stream().anyMatch(v -> "AUTH_BYPASS".equals(v.getType())));
    }

    @Test
    void detectsIdorByExternalId() {
        List<VulnerabilityDTO> findings = detector.detect(IDOR_CONTROLLER, "java", "InsecureDirectObjectController.java");
        assertTrue(findings.stream().anyMatch(v -> "IDOR".equals(v.getType())));
    }

    @Test
    void detectsSensitiveUserExposure() {
        List<VulnerabilityDTO> findings = detector.detect(SENSITIVE_DATA_CONTROLLER, "java", "SensitiveDataController.java");
        assertTrue(findings.stream().anyMatch(v -> "SENSITIVE_DATA_EXPOSURE".equals(v.getType())));
    }

    @Test
    void detectsSessionFixationOnLogin() {
        List<VulnerabilityDTO> findings = detector.detect(SESSION_FIXATION_CONTROLLER, "java", "SessionManagementController.java");
        assertTrue(findings.stream().anyMatch(v -> "SESSION_FIXATION".equals(v.getType())));
    }

    @Test
    void detectsPlaintextPasswordCompare() {
        List<VulnerabilityDTO> findings = detector.detect(WEAK_PASSWORD_CONTROLLER, "java", "AuthBypassController.java");
        assertTrue(findings.stream().anyMatch(v -> "WEAK_PASSWORD".equals(v.getType())));
    }

    @Test
    void detectsExceptionMessageLeak() {
        List<VulnerabilityDTO> findings = detector.detect(ERROR_LEAK_CONTROLLER, "java", "ExpressionInjectionController.java");
        assertTrue(findings.stream().anyMatch(v -> "INFORMATION_LEAK".equals(v.getType())));
    }

    @Test
    void secureControllerProducesNoAccessControlFinding() {
        List<VulnerabilityDTO> findings = detector.detect(FIXED_CONTROLLER, "java", "SecureController.java");
        assertFalse(findings.stream().anyMatch(v -> "AUTH_BYPASS".equals(v.getType())
                || "SESSION_FIXATION".equals(v.getType()) || "WEAK_PASSWORD".equals(v.getType())));
    }

    @Test
    void nonControllerCodeIsIgnored() {
        List<VulnerabilityDTO> findings = detector.detect(
                "public class Service { public String role(String role) { return role.equals(\"admin\") ? \"a\" : \"b\"; } }",
                "java", "Service.java");
        assertEquals(0, findings.size());
    }

    // ---- TODO-175：非 Spring 入口形态泛化 ----

    private static final String JAXRS_IDOR_RESOURCE = String.join("\n",
            "import javax.ws.rs.*;",
            "@Path(\"/api\")",
            "public class UserResource {",
            "    @GET",
            "    @Path(\"/user/{id}\")",
            "    public User getUser(@PathParam(\"id\") Long id) {",
            "        return userService.getUserById(id);",
            "    }",
            "}");

    private static final String JAXRS_ROLE_TRUST_RESOURCE = String.join("\n",
            "import javax.ws.rs.*;",
            "@Path(\"/admin\")",
            "public class AdminResource {",
            "    @GET",
            "    public String view(@QueryParam(\"role\") String role) {",
            "        if (role.equals(\"admin\")) {",
            "            return \"admin view\";",
            "        }",
            "        return \"denied\";",
            "    }",
            "}");

    private static final String WEBSERVLET_ADMIN_PAGE = String.join("\n",
            "import javax.servlet.annotation.WebServlet;",
            "import javax.servlet.http.*;",
            "@WebServlet(name = \"adminPage\", urlPatterns = {\"/admin/page\"})",
            "public class AdminPageServlet extends HttpServlet {",
            "    protected void doGet(HttpServletRequest request, HttpServletResponse response) {",
            "        String role = request.getParameter(\"role\");",
            "        if (role.equals(\"admin\")) {",
            "            write(response, \"admin\");",
            "        }",
            "    }",
            "}");

    @Test
    void detectsJaxrsIdorByPathParam() {
        List<VulnerabilityDTO> findings = detector.detect(JAXRS_IDOR_RESOURCE, "java", "UserResource.java");
        assertTrue(findings.stream().anyMatch(v -> "IDOR".equals(v.getType())),
                "JAX-RS @PathParam + getById 应命中 IDOR: " + findings);
    }

    @Test
    void detectsJaxrsRoleParamTrust() {
        List<VulnerabilityDTO> findings = detector.detect(JAXRS_ROLE_TRUST_RESOURCE, "java", "AdminResource.java");
        assertTrue(findings.stream().anyMatch(v -> "AUTH_BYPASS".equals(v.getType())),
                "JAX-RS @QueryParam 角色信任应命中 AUTH_BYPASS: " + findings);
    }

    @Test
    void detectsWebServletRoleParamTrust() {
        List<VulnerabilityDTO> findings = detector.detect(WEBSERVLET_ADMIN_PAGE, "java", "AdminPageServlet.java");
        assertTrue(findings.stream().anyMatch(v -> "AUTH_BYPASS".equals(v.getType())),
                "@WebServlet 入口的角色参数信任应命中 AUTH_BYPASS: " + findings);
    }

    // ---- J04-1：JFinal / Netty 入口形态 ----

    @Test
    void detectsJfinalAdminEntryWithoutAuthz() {
        String code = String.join("\n",
                "import com.jfinal.core.Controller;",
                "public class AdminController extends Controller {",
                "    public void adminPanel() {",
                "        String role = getPara(\"role\");",
                "        render(\"admin.html\");",
                "    }",
                "}");
        List<VulnerabilityDTO> findings = detector.detect(code, "java", "AdminController.java");
        assertTrue(findings.stream().anyMatch(v -> "AUTH_BYPASS".equals(v.getType())),
                "JFinal admin 命名入口无鉴权信号应命中 AUTH_BYPASS: " + findings);
    }
}
