import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;

/**
 * Netty 入站处理器命令注入（正例，J04-1）：
 * channelRead 消息本体（远端输入）流入 Runtime.exec。
 */
public class NettyChannelCommandInjectionVulnerable extends SimpleChannelInboundHandler<String> {

    @Override
    protected void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
        String cmd = String.valueOf(msg);
        Runtime.getRuntime().exec(cmd);
        ctx.write("done");
    }
}
