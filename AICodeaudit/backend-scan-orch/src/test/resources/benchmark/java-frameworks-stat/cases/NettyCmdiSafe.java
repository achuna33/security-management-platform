import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;

public class NettyCmdiSafe extends SimpleChannelInboundHandler<String> {

    @Override
    protected void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
        Runtime.getRuntime().exec("uptime");
        ctx.writeAndFlush("done\n");
    }
}
