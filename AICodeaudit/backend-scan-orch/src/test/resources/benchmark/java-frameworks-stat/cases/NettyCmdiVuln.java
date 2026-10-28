import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;

public class NettyCmdiVuln extends SimpleChannelInboundHandler<String> {

    @Override
    protected void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
        String cmd = String.valueOf(msg);
        Runtime.getRuntime().exec(cmd);
        ctx.write("done");
    }
}
