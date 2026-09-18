<%@ Page Language="C#" Inherits="Demo.Default" CodeBehind="Default.aspx.cs" %>
<html>
<body>
<%= Request["q"] %>
<%: Request["safe"] %>
<%
  Response.Write(Request["x"]);
  var cmd = new System.Data.SqlClient.SqlCommand("SELECT " + Request["id"]);
%>
</body>
</html>
