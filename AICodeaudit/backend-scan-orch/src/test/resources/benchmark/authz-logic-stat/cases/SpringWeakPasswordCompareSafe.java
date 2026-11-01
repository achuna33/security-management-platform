import org.mindrot.jbcrypt.BCrypt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SpringWeakPasswordCompareSafe {

    @PostMapping("/legacy/verify")
    public boolean verify(@RequestParam String username, @RequestParam String password) {
        User user = userDao.findByName(username);
        if (user == null) {
            return false;
        }
        String stored = user.getPassword();
        return BCrypt.checkpw(password, stored);
    }
}
