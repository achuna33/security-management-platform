import java.io.FileInputStream;

public class DubboPathVuln implements FileService {

    public byte[] fetch(String fileName) throws Exception {
        FileInputStream input = new FileInputStream("/dubbo/share/" + fileName);
        byte[] buffer = new byte[4096];
        input.read(buffer);
        input.close();
        return buffer;
    }
}
