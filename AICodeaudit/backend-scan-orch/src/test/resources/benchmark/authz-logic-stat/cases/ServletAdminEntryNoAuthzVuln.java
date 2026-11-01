import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ServletAdminEntryNoAuthzVuln extends HttpServlet {

    public void adminWipe(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.getWriter().write("wipe done");
    }
}
