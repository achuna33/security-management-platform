import org.apache.ibatis.annotations.Param;

public class MybatisParamCmdiSafe {

    public void run(@Param("cmd") String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
    }
}
