package baseline.positive;

class PathTraversalDirect {
    byte[] read(javax.servlet.http.HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        return java.nio.file.Files.readAllBytes(java.nio.file.Paths.get("/srv/files", name));
    }
}
