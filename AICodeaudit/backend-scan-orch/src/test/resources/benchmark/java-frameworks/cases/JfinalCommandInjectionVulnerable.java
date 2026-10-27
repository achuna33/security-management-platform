import com.jfinal.core.Controller;

/**
 * JFinal 控制器命令注入（正例，J04-1）：getPara 取参拼接进 Runtime.exec。
 */
public class JfinalCommandInjectionVulnerable extends Controller {

    public void ping() throws Exception {
        String ip = getPara("ip");
        Runtime.getRuntime().exec("ping -c 1 " + ip);
        renderText("done");
    }
}
