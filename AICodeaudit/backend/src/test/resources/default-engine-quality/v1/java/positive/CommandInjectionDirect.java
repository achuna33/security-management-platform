package baseline.positive;

class CommandInjectionDirect {
    void run(javax.servlet.http.HttpServletRequest request) throws Exception {
        String command = request.getParameter("command");
        Runtime.getRuntime().exec(command);
    }
}
