import com.jfinal.core.Controller;

/**
 * JFinal 控制器：继承 Controller 后以动作方法名映射路由，getPara 系列取请求参数。
 */
public class PingController extends Controller {

    public void ping() throws Exception {
        String ip = getPara("ip");
        Runtime.getRuntime().exec("ping -c 1 " + ip);
        renderText("done");
    }
}
