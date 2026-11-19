package com.acme.mall.common;

/**
 * 当前请求的登录身份。由登录态拦截器在请求进入业务代码前写入。
 */
public class CurrentUser {

    private Long uid;
    private String username;
    private RoleLabel role;
    /** 商家账号所属店铺，普通会员为空 */
    private Long shopId;
    /** 身份来源：true 表示令牌调用，false 表示网页会话 */
    private boolean fromToken;

    public CurrentUser() {
    }

    public CurrentUser(Long uid, String username, RoleLabel role, Long shopId, boolean fromToken) {
        this.uid = uid;
        this.username = username;
        this.role = role;
        this.shopId = shopId;
        this.fromToken = fromToken;
    }

    public boolean hasRole(RoleLabel expected) {
        return role != null && role == expected;
    }

    /**
     * 层级比较：当前角色是否不低于期望角色。
     */
    public boolean atLeast(RoleLabel expected) {
        return role != null && role.getRank() >= expected.getRank();
    }

    public Long getUid() {
        return uid;
    }

    public void setUid(Long uid) {
        this.uid = uid;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public RoleLabel getRole() {
        return role;
    }

    public void setRole(RoleLabel role) {
        this.role = role;
    }

    public Long getShopId() {
        return shopId;
    }

    public void setShopId(Long shopId) {
        this.shopId = shopId;
    }

    public boolean isFromToken() {
        return fromToken;
    }

    public void setFromToken(boolean fromToken) {
        this.fromToken = fromToken;
    }
}
