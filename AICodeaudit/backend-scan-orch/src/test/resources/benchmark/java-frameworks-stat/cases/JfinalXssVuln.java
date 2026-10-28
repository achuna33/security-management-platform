import com.jfinal.core.Controller;
import java.io.PrintWriter;

public class JfinalXssVuln extends Controller {

    public void comment() throws Exception {
        String comment = getPara("comment");
        PrintWriter writer = getResponse().getWriter();
        writer.println("<div>" + comment + "</div>");
        renderNull();
    }
}
