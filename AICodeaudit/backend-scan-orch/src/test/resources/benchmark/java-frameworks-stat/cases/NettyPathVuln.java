import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;
import java.io.FileInputStream;

public class NettyPathVuln extends SimpleChannelInboundHandler<String> {

    @Override
    protected void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
        String fileName = String.valueOf(msg);
        FileInputStream input = new FileInputStream("/data/share/" + fileName);
        input.close();
        ctx.write("done");
    }
}
