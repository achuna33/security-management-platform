package baseline.positive;

class UnsafeDeserializationFramework {
    @org.springframework.web.bind.annotation.PostMapping("/restore")
    Object restore(javax.servlet.http.HttpServletRequest request) throws Exception {
        return new java.io.ObjectInputStream(request.getInputStream()).readObject();
    }
}
