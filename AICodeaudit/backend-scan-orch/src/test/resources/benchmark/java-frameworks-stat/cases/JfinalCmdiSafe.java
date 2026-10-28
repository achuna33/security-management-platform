import com.jfinal.core.Controller;

public class JfinalCmdiSafe extends Controller {

    public void ping() throws Exception {
        Runtime.getRuntime().exec("ping -c 1 127.0.0.1");
        renderText("done");
    }
}
