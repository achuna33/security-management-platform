<%@ page import="java.sql.Connection" %>
<%@ page import="java.sql.DriverManager" %>
<%@ page import="java.sql.Statement" %>
<%@ page import="java.sql.ResultSet" %>
<%-- 漏洞（SQL 注入，JSP 脚本段）：内建 request 对象取参拼接查询。期望命中 SQL_INJECTION。 --%>
<%
    String keyword = request.getParameter("keyword");
    Connection connection = DriverManager.getConnection("jdbc:mysql://localhost/lab");
    Statement stmt = connection.createStatement();
    ResultSet rs = stmt.executeQuery("select * from orders where remark like '%" + keyword + "%'");
    while (rs.next()) {
        out.println(rs.getString(2));
    }
%>
<html><body>orders</body></html>
