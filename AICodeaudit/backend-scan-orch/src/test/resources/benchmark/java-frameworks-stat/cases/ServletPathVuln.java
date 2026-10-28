import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.FileInputStream;

public class ServletPathVuln extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String file = request.getParameter("file");
        FileInputStream input = new FileInputStream("/var/app/data/" + file);
        input.close();
        response.getWriter().write("done");
    }
}
