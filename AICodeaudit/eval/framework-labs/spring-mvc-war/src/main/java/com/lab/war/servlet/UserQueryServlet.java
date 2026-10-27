package com.lab.war.servlet;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;

/**
 * 漏洞（SQL 注入）：请求参数拼接进 Statement.executeQuery。
 * 期望命中：SQL_INJECTION（严重）。
 */
public class UserQueryServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        String id = request.getParameter("id");
        try {
            Connection connection = DriverManager.getConnection("jdbc:mysql://localhost/lab");
            Statement statement = connection.createStatement();
            ResultSet resultSet = statement.executeQuery("select * from users where id = " + id);
            response.getWriter().write(resultSet.next() ? resultSet.getString(2) : "none");
        } catch (Exception e) {
            response.sendError(500);
        }
    }
}
