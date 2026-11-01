import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * 已知边界用例：Servlet getParameter 形态的外部 ID（非注解注入参数），
 * 当前行级检测器仅识别注解注入参数（@PathVariable/@PathParam/@RequestParam），
 * 预期如实计 FN（基准驱动下轮靶点）。
 */
public class ServletIdorParamVuln extends HttpServlet {

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String uid = request.getParameter("uid");
        response.getWriter().write(userDao.loadById(uid).toJson());
    }
}
