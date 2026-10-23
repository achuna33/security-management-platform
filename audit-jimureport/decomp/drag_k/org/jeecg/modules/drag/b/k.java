/*
 * Decompiled with CFR 0.152.
 * 
 * Could not load the following classes:
 *  lombok.Generated
 *  org.apache.commons.io.IOUtils
 *  org.jeecg.modules.jmreport.common.annotation.JimuNoLoginRequired
 *  org.slf4j.Logger
 *  org.slf4j.LoggerFactory
 *  org.springframework.web.bind.annotation.PathVariable
 *  org.springframework.web.bind.annotation.RequestMapping
 *  org.springframework.web.bind.annotation.RequestMethod
 *  org.springframework.web.bind.annotation.RestController
 */
package org.jeecg.modules.drag.b;

import java.io.IOException;
import java.io.InputStream;
import lombok.Generated;
import org.apache.commons.io.IOUtils;
import org.jeecg.modules.jmreport.common.annotation.JimuNoLoginRequired;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

@RestController(value="onlDragMockController")
@RequestMapping(value={"/drag/mock"})
public class k {
    @Generated
    private static final Logger a = LoggerFactory.getLogger(k.class);
    private final String b = "classpath:org/jeecg/modules/drag/config/json";

    @JimuNoLoginRequired
    @RequestMapping(value={"/json/{filename}"}, method={RequestMethod.GET})
    public String a(@PathVariable(value="filename") String filename) {
        String jsonpath = "classpath:org/jeecg/modules/drag/config/json/" + filename + ".json";
        return this.b(jsonpath);
    }

    private String b(String jsonSrc) {
        String json = "";
        try {
            InputStream stream = this.getClass().getClassLoader().getResourceAsStream(jsonSrc.replace("classpath:", ""));
            json = IOUtils.toString((InputStream)stream, (String)"UTF-8");
        }
        catch (IOException e) {
            a.error(e.getMessage(), (Throwable)e);
        }
        return json;
    }
}
