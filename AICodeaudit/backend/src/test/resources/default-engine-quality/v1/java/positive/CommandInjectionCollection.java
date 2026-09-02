package baseline.positive;

class CommandInjectionCollection {
    void run(javax.servlet.http.HttpServletRequest request) throws Exception {
        java.util.List<String> commands = new java.util.ArrayList<String>();
        commands.add(request.getParameter("command"));
        Runtime.getRuntime().exec(commands.get(0));
    }
}
