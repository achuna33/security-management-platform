import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;

/**
 * 传统 WAR 形态的 Servlet：类不带任何注解，仅由 WEB-INF/web.xml 的
 * servlet/servlet-mapping 声明暴露（web.xml 中 servlet-class 指向本类）。
 */
public class UserQueryServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response,
                         Connection connection) throws IOException {
        String id = request.getParameter("id");
        try {
            PreparedStatement statement = connection.prepareStatement("select * from users where id = ?");
            statement.setString(1, id);
            statement.executeQuery();
        } catch (Exception ignored) {
            response.sendError(500);
        }
        response.getWriter().write("done");
    }
}
