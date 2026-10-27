import org.noear.solon.annotation.Controller;
import org.noear.solon.annotation.Mapping;
import org.noear.solon.annotation.Param;

/**
 * Solon 控制器：@Mapping 声明路由，@Param 绑定请求参数。
 */
@Controller
public class ToolController {

    @Mapping("/ping")
    public String ping(@Param("host") String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "ok";
    }
}
