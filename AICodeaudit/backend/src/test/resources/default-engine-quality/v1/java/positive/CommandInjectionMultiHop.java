package baseline.positive;

class CommandInjectionMultiHop {
    void entry(javax.servlet.http.HttpServletRequest request) throws Exception {
        forward(request.getParameter("command"));
    }

    void forward(String command) throws Exception {
        Runtime.getRuntime().exec(command);
    }
}
