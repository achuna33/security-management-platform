import org.apache.ibatis.annotations.Param;

/**
 * MyBatis @Param 同名防护反例（J04-1）：非 Solon 文件内的 @Param 不是 Web 入口，
 * 参数流入 sink 不得按命令注入告警（FQN/文件级防护）。
 */
public class MybatisParamNotWebSourceSafe {

    public void run(@Param("cmd") String cmd) throws Exception {
        Runtime.getRuntime().exec(cmd);
    }
}
