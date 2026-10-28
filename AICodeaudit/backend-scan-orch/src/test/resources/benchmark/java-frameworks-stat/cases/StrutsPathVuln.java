import com.opensymphony.xwork2.ActionSupport;
import java.io.FileInputStream;

public class StrutsPathVuln extends ActionSupport {

    private String fileName;

    public void setFileName(String fileName) {
        this.fileName = fileName;
    }

    public String getFileName() {
        return fileName;
    }

    public String execute() throws Exception {
        FileInputStream input = new FileInputStream("/data/reports/" + getFileName());
        input.close();
        return SUCCESS;
    }
}
