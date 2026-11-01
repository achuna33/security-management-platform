import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SpringExceptionLeakVuln {

    @GetMapping("/price")
    public String price(@RequestParam String symbol) {
        try {
            return quoteService.quote(symbol);
        } catch (Exception e) {
            return "quote failed: " + e.getMessage();
        }
    }
}
