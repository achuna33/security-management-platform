package baseline.negative;

class SqlInjectionWhitelist {
    void run(javax.servlet.http.HttpServletRequest request, java.sql.Statement statement) throws Exception {
        String requestedDirection = request.getParameter("direction");
        String direction = "desc".equalsIgnoreCase(requestedDirection) ? "DESC" : "ASC";
        String sql = "select * from users order by created_at " + direction;
        statement.executeQuery(sql);
    }
}
