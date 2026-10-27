import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;

/**
 * Netty 入站处理器常量命令（反例，J04-1）：不消费消息本体。
 */
public class NettyChannelConstantSafe extends SimpleChannelInboundHandler<String> {

    @Override
    protected void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
        Runtime.getRuntime().exec("uptime");
        ctx.writeAndFlush("done\n");
    }
}
