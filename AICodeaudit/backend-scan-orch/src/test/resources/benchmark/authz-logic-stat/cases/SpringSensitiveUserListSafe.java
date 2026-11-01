import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import java.util.List;

@RestController
public class SpringSensitiveUserListSafe {

    @GetMapping("/api/users")
    public List<UserSummaryDto> listUsers(@RequestParam(defaultValue = "0") int page) {
        // DTO 投影剥离口令哈希等敏感字段，且分页返回
        return userMapper.toSummaryList(userService.findActive(page));
    }
}
