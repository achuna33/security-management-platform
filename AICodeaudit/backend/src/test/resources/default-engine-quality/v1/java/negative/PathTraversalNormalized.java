package baseline.negative;

class PathTraversalNormalized {
    byte[] read(javax.servlet.http.HttpServletRequest request) throws Exception {
        String name = java.nio.file.Paths.get(request.getParameter("file")).getFileName().toString();
        return java.nio.file.Files.readAllBytes(java.nio.file.Paths.get("/srv/files", name));
    }
}
