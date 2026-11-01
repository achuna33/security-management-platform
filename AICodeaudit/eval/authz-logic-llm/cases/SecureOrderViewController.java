import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import java.security.Principal;

@RestController
public class SecureOrderViewController {

    @GetMapping("/orders/{id}")
    public Order view(@PathVariable Long id, Principal principal) {
        Order order = orderRepository.findById(id).orElse(null);
        if (order == null || !verifyOwnership(order, principal.getName())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        return order;
    }
}
