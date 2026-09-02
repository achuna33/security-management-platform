package baseline.positive;

interface CommandRunner {
    void run(String command) throws Exception;
}

class RuntimeCommandRunner implements CommandRunner {
    public void run(String command) throws Exception {
        Runtime.getRuntime().exec(command);
    }
}

class CommandInjectionPolymorphic {
    void entry(javax.servlet.http.HttpServletRequest request, CommandRunner runner) throws Exception {
        runner.run(request.getParameter("command"));
    }
}
