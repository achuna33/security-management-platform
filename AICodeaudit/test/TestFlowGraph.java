public class TestFlowGraph {
    public static void main(String[] args) {
        String input = "test input";
        String processed = processInput(input);
        System.out.println(processed);
    }
    
    private static String processInput(String input) {
        String transformed = transform(input);
        String validated = validate(transformed);
        return validated;
    }
    
    private static String transform(String input) {
        return input.toUpperCase();
    }
    
    private static String validate(String input) {
        return "VALID_" + input;
    }
}