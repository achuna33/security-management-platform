<%@ page import="java.sql.Connection" %>
<%@ page import="java.sql.Statement" %>
<%@ page import="java.sql.ResultSet" %>
<%
    String userId = request.getParameter("userId");
    Connection connection = (Connection) application.getAttribute("db");
    Statement statement = connection.createStatement();
    ResultSet rs = statement.executeQuery("select * from users where id = " + userId);
%>
<html><body><%= rs.next() %></body></html>
