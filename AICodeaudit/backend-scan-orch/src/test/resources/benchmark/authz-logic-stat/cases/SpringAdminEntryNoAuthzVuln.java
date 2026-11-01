import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class SpringAdminEntryNoAuthzVuln {

    @GetMapping("/admin/console")
    public String adminConsole(Model model) {
        model.addAttribute("mode", "readonly");
        return "admin/console";
    }
}
