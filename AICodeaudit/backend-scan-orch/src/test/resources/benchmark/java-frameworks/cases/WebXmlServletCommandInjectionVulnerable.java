import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * web.xml 声明式 Servlet 命令注入（正例）：
 * 类不带任何注解，仅由 WEB-INF/web.xml 的 servlet-mapping 暴露（传统 WAR 形态）。
 */
public class WebXmlServletCommandInjectionVulnerable extends HttpServlet {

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
