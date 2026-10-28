import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.Socket;

public class ServletSsrfVuln extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String targetHost = request.getParameter("targetHost");
        int port = Integer.parseInt(request.getParameter("port"));
        Socket socket = new Socket(targetHost, port);
        socket.close();
        response.getWriter().write("done");
    }
}
