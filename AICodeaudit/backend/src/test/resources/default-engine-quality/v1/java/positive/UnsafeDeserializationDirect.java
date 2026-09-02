package baseline.positive;

class UnsafeDeserializationDirect {
    Object read(javax.servlet.http.HttpServletRequest request) throws Exception {
        java.io.ObjectInputStream input = new java.io.ObjectInputStream(request.getInputStream());
        return input.readObject();
    }
}
