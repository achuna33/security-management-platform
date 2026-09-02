package baseline.positive;

class ArbitraryFileWriteDirect {
    void write(javax.servlet.http.HttpServletRequest request, byte[] content) throws Exception {
        String name = request.getParameter("file");
        java.nio.file.Files.write(java.nio.file.Paths.get(name), content);
    }
}
