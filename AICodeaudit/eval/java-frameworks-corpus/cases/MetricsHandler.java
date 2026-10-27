import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;

/**
 * Netty 入站处理器：channelRead 的 msg 形参即远端对端发来的消息本体。
 */
public class MetricsHandler extends SimpleChannelInboundHandler<String> {

    @Override
    protected void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
        Runtime.getRuntime().exec("uptime");
        ctx.writeAndFlush("done\n");
    }
}
