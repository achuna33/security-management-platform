package com.lab.war.safe;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * 对照（安全）：常量命令，不消费请求参数。期望：不报命令注入。
 */
public class PingServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        try {
            Runtime.getRuntime().exec("ping -c 1 127.0.0.1");
        } catch (Exception ignored) {
        }
        response.getWriter().write("pong");
    }
}
