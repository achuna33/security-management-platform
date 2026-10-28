<%@ page import="java.sql.Connection" %>
<%@ page import="java.sql.PreparedStatement" %>
<%@ page import="java.sql.ResultSet" %>
<%
    String userId = request.getParameter("userId");
    Connection connection = (Connection) application.getAttribute("db");
    PreparedStatement statement = connection.prepareStatement("select * from users where id = ?");
    statement.setString(1, userId);
    ResultSet rs = statement.executeQuery();
%>
<html><body><%= rs.next() %></body></html>
