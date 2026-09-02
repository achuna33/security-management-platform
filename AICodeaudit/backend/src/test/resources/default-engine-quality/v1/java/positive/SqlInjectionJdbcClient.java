package baseline.positive;

class SqlInjectionJdbcClient {
    void run(javax.servlet.http.HttpServletRequest request, Object jdbcClient) {
        String table = request.getParameter("table");
        String sql = "select * from " + table;
        jdbcClient.sql(sql);
    }
}
