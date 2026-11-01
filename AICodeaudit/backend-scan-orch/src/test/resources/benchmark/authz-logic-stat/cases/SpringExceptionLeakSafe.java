import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SpringExceptionLeakSafe {

    @GetMapping("/price")
    public String price(@RequestParam String symbol) {
        try {
            return quoteService.quote(symbol);
        } catch (Exception e) {
            // 原始异常只写服务端日志，客户端返回通用提示
            log.warn("quote failed", e);
            return "quote failed";
        }
    }
}
