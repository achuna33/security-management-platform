package baseline.positive;

class SqlInjectionFrameworkRaw {
    void run(javax.servlet.http.HttpServletRequest request, org.hibernate.Session session) {
        String order = request.getParameter("order");
        String sql = java.text.MessageFormat.format(
                "select u from User u order by {0}", order);
        session.createSelectionQuery(sql);
    }
}
