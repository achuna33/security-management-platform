import org.noear.solon.annotation.Controller;
import org.noear.solon.annotation.Mapping;
import org.noear.solon.annotation.Param;

/**
 * Solon 控制器命令注入（正例，J04-1）：@Param 绑定参数拼接进 Runtime.exec。
 */
@Controller
public class SolonCommandInjectionVulnerable {

    @Mapping("/ping")
    public String ping(@Param("host") String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "ok";
    }
}
