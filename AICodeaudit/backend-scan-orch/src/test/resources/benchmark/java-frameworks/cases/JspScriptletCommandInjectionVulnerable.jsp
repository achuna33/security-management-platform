<%@ page import="java.util.List" %>
<%@ page import="java.sql.Connection" %>
<%@ page import="java.sql.Statement" %>
<%@ page import="java.sql.ResultSet" %>
<%--
  JSP 脚本段命令注入（正例）：内建 request 对象取参后进入 Runtime.exec。
--%>
<%
    String cmd = request.getParameter("cmd");
    if (cmd != null && !cmd.isEmpty()) {
        Runtime.getRuntime().exec(cmd);
    }
%>
<html><body>executed</body></html>
