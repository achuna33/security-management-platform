package baseline.negative;

class UnsafeDeserializationFiltered {
    Object read(java.io.InputStream stream) throws Exception {
        java.io.ObjectInputFilter filter = info -> info.serialClass() == String.class
                ? java.io.ObjectInputFilter.Status.ALLOWED
                : java.io.ObjectInputFilter.Status.REJECTED;
        java.io.ObjectInputStream input = new java.io.ObjectInputStream(stream);
        input.setObjectInputFilter(filter);
        return input.readObject();
    }
}
