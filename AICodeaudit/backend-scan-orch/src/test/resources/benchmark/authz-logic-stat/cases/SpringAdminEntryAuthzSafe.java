import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class SpringAdminEntryAuthzSafe {

    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/admin/console")
    public String adminConsole(Model model) {
        model.addAttribute("mode", "readonly");
        return "admin/console";
    }
}
