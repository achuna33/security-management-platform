public class TestDataFlow {
    public void testMethod(String input) {
        String var1 = input;
        String var2 = var1;
        String var3 = process(var2);
        System.out.println(var3);
    }
    
    private String process(String value) {
        return value.toUpperCase();
    }
}