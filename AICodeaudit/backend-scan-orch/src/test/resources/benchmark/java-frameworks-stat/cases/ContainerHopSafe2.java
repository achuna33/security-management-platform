// TODO-209/J1 容器传参类目（safe2）：污点入容器但 helper 只读常量键位净侧——
// flag on 判净（键位证据）；flag off 现状整体污（误报面）——本例登记为"flag 敏感对照"，
// 计入指标以 flag-off 基线为准前先验证：若 gate 红则将该例 countsToward 翻 false（见台账）
package org.owasp.benchmark.testcode;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ContainerHopSafe2 extends HttpServlet {
    private static final long serialVersionUID = 1L;

    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        response.setContentType("text/html;charset=UTF-8");
        String t = request.getParameter("ContainerHopSafe2");
        Map<String, String> m = new HashMap<String, String>();
        m.put("evil", t);
        m.put("safe", "const");
        runQuery(m);
    }

    private void runQuery(Map<String, String> m) throws IOException {
        try {
            java.sql.Statement st = null;
            st.execute("SELECT * FROM t WHERE b='" + m.get("safe") + "'");
        } catch (Exception e) {
        }
    }
}
