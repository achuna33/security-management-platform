package com.lab.war.servlet;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * 漏洞（命令注入）：web.xml 声明的管理接口，请求参数直接拼接进 Runtime.exec。
 * 期望命中：COMMAND_INJECTION（高危）。
 */
public class AdminServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        String command = request.getParameter("command");
        try {
            Runtime.getRuntime().exec(command);
        } catch (Exception e) {
            response.sendError(500, "exec failed: " + e.getMessage());
        }
        response.getWriter().write("done");
    }
}
