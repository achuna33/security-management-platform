/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  lombok.Generated
 *  org.apache.commons.lang3.StringUtils
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.web.multipart.MultipartFile
 */
package org.jeecg.modules.jmreport.desreport.util;

import java.io.IOException;
import java.io.InputStream;
import java.util.HashMap;
import java.util.regex.Pattern;
import lombok.Generated;
import org.apache.commons.lang3.StringUtils;
import org.jeecg.modules.jmreport.common.expetion.JimuReportException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.multipart.MultipartFile;

public class c {
    @Generated
    private static final Logger b = LoggerFactory.getLogger(c.class);
    private static String[] c = new String[]{"jsp", "php", "html", "bat", "xml", "sql", "java", "sh", "ini", "cmd"};
    static final HashMap<String, String> a = new HashMap();

    public static void a(MultipartFile file) throws Exception {
        String suffix = org.jeecg.modules.jmreport.desreport.util.c.b(file);
        for (String type : c) {
            if (!type.contains(suffix)) continue;
            throw new JimuReportException("\u4e0a\u4f20\u5931\u8d25\uff0c\u975e\u6cd5\u6587\u4ef6\u7c7b\u578b\uff1a" + suffix);
        }
    }

    /*
     * WARNING - Removed try catching itself - possible behaviour change.
     */
    private static String b(MultipartFile file) throws Exception {
        String fileExtendName = null;
        try (InputStream is = null;){
            is = file.getInputStream();
            byte[] b = new byte[10];
            is.read(b, 0, b.length);
            String fileTypeHex = String.valueOf(org.jeecg.modules.jmreport.desreport.util.c.a(b));
            for (String key : a.keySet()) {
                if (!key.toLowerCase().startsWith(fileTypeHex.toLowerCase().substring(0, 5)) && !fileTypeHex.toLowerCase().substring(0, 5).startsWith(key.toLowerCase())) continue;
                fileExtendName = a.get(key);
                break;
            }
            if (StringUtils.isBlank(fileExtendName)) {
                String fileName = file.getOriginalFilename();
                if (-1 == fileName.indexOf(".")) {
                    String string = "";
                    return string;
                }
                String string = org.jeecg.modules.jmreport.desreport.util.c.b(fileName);
                return string;
            }
            is.close();
            String string = fileExtendName;
            return string;
        }
    }

    private static String a(byte[] src) {
        StringBuilder stringBuilder = new StringBuilder();
        if (src == null || src.length <= 0) {
            return null;
        }
        for (int i = 0; i < src.length; ++i) {
            int v = src[i] & 0xFF;
            String hv = Integer.toHexString(v);
            if (hv.length() < 2) {
                stringBuilder.append(0);
            }
            stringBuilder.append(hv);
        }
        return stringBuilder.toString();
    }

    private static String b(String fileName) {
        return fileName.substring(fileName.lastIndexOf(".") + 1, fileName.length());
    }

    public static void a(String imgPath) throws IOException {
        String suffix = org.jeecg.modules.jmreport.desreport.util.c.b(imgPath);
        String pattern = "(?i)^[^?]+\\.(jpg|jpeg|png|gif|bmp|svg|ico|doc|docx|ppt|pptx|xls|xlsx)$";
        boolean isImage = Pattern.matches(pattern, imgPath);
        if (!isImage) {
            throw new JimuReportException("\u4e0b\u8f7d\u5931\u8d25\uff0c\u975e\u6cd5\u6587\u4ef6\uff1a" + imgPath);
        }
    }

    static {
        a.put("3c25402070616765206c", "jsp");
        a.put("3c3f7068700a0a2f2a2a0a202a205048", "php");
        a.put("3c21444f435459504520", "html");
        a.put("406563686f206f66660d", "bat");
        a.put("3c3f786d6c2076657273", "xml");
        a.put("494e5345525420494e54", "sql");
        a.put("7061636b616765207765", "java");
        a.put("35cf0594c0b1435bb249b4304798ff4c", "sh");
        a.put("235468697320636f6e66", "ini");
        a.put("d8478c35e68743cfabce143ca718caca", "cmd");
    }
}
