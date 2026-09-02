package baseline.positive;

class CommandInjectionOverload {
    void run(javax.servlet.http.HttpServletRequest request) throws Exception {
        execute(request.getParameter("command"));
    }

    void execute(int ignored) {
    }

    void execute(String command) throws Exception {
        Runtime.getRuntime().exec(command);
    }
}
