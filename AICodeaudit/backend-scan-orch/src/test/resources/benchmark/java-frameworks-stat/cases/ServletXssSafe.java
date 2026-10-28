import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;

public class ServletXssSafe extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String comment = request.getParameter("comment");
        String encoded = org.owasp.esapi.ESAPI.encoder().encodeForHTML(comment);
        PrintWriter writer = response.getWriter();
        writer.println("<div>" + encoded + "</div>");
    }
}
