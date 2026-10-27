package com.lab.struts.action;

import com.opensymphony.xwork2.ActionSupport;

/**
 * 对照（安全）：setter 绑定值经白名单映射后才使用，无 sink。期望：不报。
 */
public class EchoAction extends ActionSupport {

    private static final String[] ALLOWED_ENV = {"dev", "test", "prod"};

    private String env;

    public void setEnv(String env) {
        this.env = env;
    }

    public String getEnv() {
        return env;
    }

    @Override
    public String execute() {
        for (String candidate : ALLOWED_ENV) {
            if (candidate.equals(env)) {
                return SUCCESS;
            }
        }
        return ERROR;
    }
}
