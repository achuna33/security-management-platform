package baseline.positive;

class SqlInjectionDirect {
    void run(javax.servlet.http.HttpServletRequest request, java.sql.Statement statement) throws Exception {
        String name = request.getParameter("name");
        String sql = "select * from users where name='" + name + "'";
        statement.executeQuery(sql);
    }
}
