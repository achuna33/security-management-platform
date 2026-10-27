import org.apache.ibatis.annotations.Param;

/**
 * 数据访问层辅助类：@Param 为 MyBatis 映射器参数注解。
 */
public class BatchJobRunner {

    public void run(@Param("cmd") String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
    }
}
