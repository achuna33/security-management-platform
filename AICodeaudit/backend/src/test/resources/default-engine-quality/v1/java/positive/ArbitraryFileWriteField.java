package baseline.positive;

class ArbitraryFileWriteField {
    private String target;

    void configure(javax.servlet.http.HttpServletRequest request) {
        target = request.getParameter("file");
    }

    void write(byte[] content) throws Exception {
        java.nio.file.Files.write(java.nio.file.Paths.get(target), content);
    }
}
