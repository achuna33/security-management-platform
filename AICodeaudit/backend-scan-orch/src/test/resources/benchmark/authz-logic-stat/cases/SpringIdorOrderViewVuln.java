import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import java.util.Optional;

@RestController
public class SpringIdorOrderViewVuln {

    @GetMapping("/orders/{id}")
    public Order view(@PathVariable Long id) {
        Optional<Order> order = orderRepository.findById(id);
        return order.orElse(null);
    }
}
