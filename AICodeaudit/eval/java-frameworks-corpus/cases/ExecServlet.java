import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * 传统 WAR 形态的 Servlet：类不带任何注解，仅由 WEB-INF/web.xml 的
 * servlet/servlet-mapping 声明暴露（web.xml 中 servlet-class 指向本类）。
 */
public class ExecServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String command = request.getParameter("command");
        Runtime runtime = Runtime.getRuntime();
        try {
            runtime.exec(command);
        } catch (Exception ignored) {
            response.sendError(500);
        }
        response.getWriter().write("done");
    }
}
