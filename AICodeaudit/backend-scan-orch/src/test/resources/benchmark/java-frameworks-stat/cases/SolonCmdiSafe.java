import org.noear.solon.annotation.Controller;
import org.noear.solon.annotation.Mapping;
import org.noear.solon.annotation.Param;

@Controller
public class SolonCmdiSafe {

    @Mapping("/ping")
    public String ping(@Param("host") String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 127.0.0.1");
        return "ok";
    }
}
