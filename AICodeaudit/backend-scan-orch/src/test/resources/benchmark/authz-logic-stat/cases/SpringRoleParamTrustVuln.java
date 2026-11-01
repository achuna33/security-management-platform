import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
public class SpringRoleParamTrustVuln {

    @GetMapping("/dashboard")
    public String dashboard(@RequestParam String role) {
        if ("admin".equals(role)) {
            return "admin-dashboard";
        }
        return "dashboard";
    }
}
