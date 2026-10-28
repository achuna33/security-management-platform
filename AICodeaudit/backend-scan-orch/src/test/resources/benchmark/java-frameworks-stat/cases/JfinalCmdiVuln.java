import com.jfinal.core.Controller;

public class JfinalCmdiVuln extends Controller {

    public void ping() throws Exception {
        String ip = getPara("ip");
        Runtime.getRuntime().exec("ping -c 1 " + ip);
        renderText("done");
    }
}
