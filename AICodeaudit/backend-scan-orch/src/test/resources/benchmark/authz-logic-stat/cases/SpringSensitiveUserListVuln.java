import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import java.util.List;

@RestController
public class SpringSensitiveUserListVuln {

    @GetMapping("/api/users")
    public List<User> listUsers() {
        return userService.findAll();
    }
}
