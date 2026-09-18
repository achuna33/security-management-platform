<%@ Language="VBScript" %>
<%
Dim q
q = Request("q")
Response.Write Server.HTMLEncode(q)
%>
