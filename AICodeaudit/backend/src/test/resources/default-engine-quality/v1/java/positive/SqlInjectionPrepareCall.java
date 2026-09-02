package baseline.positive;

class SqlInjectionPrepareCall {
    void run(javax.servlet.http.HttpServletRequest request, java.sql.Connection connection) throws Exception {
        String procedure = request.getParameter("procedure");
        String sql = "call " + procedure + "(?)";
        connection.prepareCall(sql);
    }
}
