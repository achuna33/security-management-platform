package baseline.negative;

class CommandInjectionConstant {
    void run() throws Exception {
        Runtime.getRuntime().exec("/usr/bin/id");
    }
}
