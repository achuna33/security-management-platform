package baseline.positive;

class SqlInjectionJdbcBatch {
    void run(javax.servlet.http.HttpServletRequest request, java.sql.Statement statement) throws Exception {
        String table = request.getParameter("table");
        String sql = "delete from ".concat(table);
        statement.addBatch(sql);
    }
}
