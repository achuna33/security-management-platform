package baseline.negative;

class ArbitraryFileWriteWhitelist {
    void write(String fileId, byte[] content) throws Exception {
        java.util.Map<String, String> allowed = java.util.Collections.singletonMap("avatar", "avatar.png");
        String name = allowed.get(fileId);
        if (name == null) {
            throw new IllegalArgumentException("unknown file id");
        }
        java.nio.file.Files.write(java.nio.file.Paths.get("/srv/uploads", name), content);
    }
}
