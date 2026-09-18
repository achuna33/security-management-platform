<%@ Language="VBScript" %>
<%
Dim q
q = Request("q")
Response.Write q
sql = "SELECT * FROM t WHERE q='" & q & "'"
conn.Execute sql
%>
