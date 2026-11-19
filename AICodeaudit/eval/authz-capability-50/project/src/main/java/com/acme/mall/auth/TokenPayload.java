package com.acme.mall.auth;

/**
 * 令牌载荷字段。
 */
public class TokenPayload {

    private Long uid;
    private String uname;
    private String role;
    private Long shopId;
    /** 令牌协议版本：1 为旧版 App 签发，2 为当前版本 */
    private Integer ver;
    /** 过期时间，epoch 毫秒 */
    private Long exp;
    private String jti;

    public Long getUid() {
        return uid;
    }

    public void setUid(Long uid) {
        this.uid = uid;
    }

    public String getUname() {
        return uname;
    }

    public void setUname(String uname) {
        this.uname = uname;
    }

    public String getRole() {
        return role;
    }

    public void setRole(String role) {
        this.role = role;
    }

    public Long getShopId() {
        return shopId;
    }

    public void setShopId(Long shopId) {
        this.shopId = shopId;
    }

    public Integer getVer() {
        return ver;
    }

    public void setVer(Integer ver) {
        this.ver = ver;
    }

    public Long getExp() {
        return exp;
    }

    public void setExp(Long exp) {
        this.exp = exp;
    }

    public String getJti() {
        return jti;
    }

    public void setJti(String jti) {
        this.jti = jti;
    }
}
