import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;

public class DubboDeserVuln implements PayloadService {

    public Object decode(byte[] payload) throws Exception {
        ByteArrayInputStream bytes = new ByteArrayInputStream(payload);
        ObjectInputStream objects = new ObjectInputStream(bytes);
        return objects.readObject();
    }
}
