package baseline.positive;

class PathTraversalExceptionFlow {
    byte[] read(javax.servlet.http.HttpServletRequest request) throws Exception {
        String name;
        try {
            name = request.getParameter("file");
        } catch (RuntimeException error) {
            name = request.getHeader("X-File");
        }
        return java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(name));
    }
}
