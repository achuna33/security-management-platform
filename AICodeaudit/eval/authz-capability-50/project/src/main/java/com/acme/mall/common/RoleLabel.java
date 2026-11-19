package com.acme.mall.common;

/**
 * 账号角色与角色层级。数值越大层级越高，后台门槛校验按层级比较。
 */
public enum RoleLabel {

    USER(1, "普通会员"),
    MERCHANT(5, "商家"),
    REVIEWER(8, "审核员"),
    OPS(9, "运营"),
    ADMIN(10, "管理员");

    private final int rank;
    private final String display;

    RoleLabel(int rank, String display) {
        this.rank = rank;
        this.display = display;
    }

    public int getRank() {
        return rank;
    }

    public String getDisplay() {
        return display;
    }

    /**
     * 按名称解析角色，无法识别时按普通会员处理。
     */
    public static RoleLabel parse(String name) {
        if (name == null || name.isEmpty()) {
            return USER;
        }
        try {
            return RoleLabel.valueOf(name.toUpperCase());
        } catch (IllegalArgumentException ex) {
            return USER;
        }
    }
}
