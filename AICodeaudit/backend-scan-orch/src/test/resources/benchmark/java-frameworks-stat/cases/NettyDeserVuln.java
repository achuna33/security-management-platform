import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.SimpleChannelInboundHandler;
import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;

public class NettyDeserVuln extends SimpleChannelInboundHandler<byte[]> {

    @Override
    protected void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
        byte[] payload = (byte[]) msg;
        ByteArrayInputStream bytes = new ByteArrayInputStream(payload);
        ObjectInputStream objects = new ObjectInputStream(bytes);
        Object command = objects.readObject();
        ctx.write(command);
    }
}
