import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ServletExceptionLeakVuln extends HttpServlet {

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        try {
            response.getWriter().write(loadConfig());
        } catch (Exception e) {
            response.getWriter().write(errorPage(e));
        }
    }

    private String errorPage(Exception e) {
        return "error: " + e.getMessage();
    }

    private String loadConfig() {
        return "config";
    }
}
