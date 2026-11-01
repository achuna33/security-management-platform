import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import java.security.Principal;

@Controller
public class SpringRoleParamTrustSafe {

    @GetMapping("/dashboard")
    public String dashboard(@RequestParam String theme, Principal principal) {
        // 角色取自服务端 Principal，不信任请求参数中的角色值
        String role = principal.getName();
        if ("admin".equals(role)) {
            return "admin-dashboard";
        }
        return "dashboard";
    }
}
