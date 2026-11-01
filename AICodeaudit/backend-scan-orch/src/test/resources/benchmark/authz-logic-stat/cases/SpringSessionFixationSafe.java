import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;

@Controller
public class SpringSessionFixationSafe {

    @PostMapping("/login")
    public String login(@RequestParam String username, @RequestParam String password,
                        HttpServletRequest request, HttpSession session) {
        User user = userDao.findByName(username);
        if (user == null) {
            return "redirect:/login?error";
        }
        // 登录成功重建会话 ID，防会话固定
        request.changeSessionId();
        session.setAttribute("user", user.getName());
        return "redirect:/home";
    }
}
