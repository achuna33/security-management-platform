package baseline.negative;

class SqlInjectionParameterized {
    void run(javax.servlet.http.HttpServletRequest request, java.sql.Connection connection) throws Exception {
        String name = request.getParameter("name");
        java.sql.PreparedStatement statement = connection.prepareStatement(
                "select * from users where name = ?");
        statement.setString(1, name);
        statement.executeQuery();
    }
}
