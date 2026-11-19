package com.acme.mall.common;

/**
 * 登录身份的线程级暂存，业务代码通过它取当前操作人。
 */
public final class CurrentUserHolder {

    private static final ThreadLocal<CurrentUser> HOLDER = new ThreadLocal<CurrentUser>();

    private CurrentUserHolder() {
    }

    public static void set(CurrentUser user) {
        HOLDER.set(user);
    }

    /**
     * 可能为空（未登录或匿名可达路径），调用方自行判空。
     */
    public static CurrentUser get() {
        return HOLDER.get();
    }

    /**
     * 取当前登录人，未登录时抛出业务异常。
     */
    public static CurrentUser require() {
        CurrentUser user = HOLDER.get();
        if (user == null || user.getUid() == null) {
            throw new BizException(ErrorCode.NOT_LOGIN);
        }
        return user;
    }

    public static void clear() {
        HOLDER.remove();
    }
}
