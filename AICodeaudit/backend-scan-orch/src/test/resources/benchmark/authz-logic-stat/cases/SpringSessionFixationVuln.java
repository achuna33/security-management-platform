import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import javax.servlet.http.HttpSession;

@Controller
public class SpringSessionFixationVuln {

    @PostMapping("/login")
    public String login(@RequestParam String username, @RequestParam String password, HttpSession session) {
        User user = userDao.findByName(username);
        if (user != null) {
            session.setAttribute("user", user.getName());
        }
        return "redirect:/home";
    }
}
