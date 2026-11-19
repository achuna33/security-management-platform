package com.acme.mall.promo;

/**
 * 会员积分与金币账户。金币以“金币分”记账（100 金币分 = 1 金币）。
 */
public class PointsAccount {

    private Long uid;
    private Long points;
    private Long coinCents;

    public Long getUid() {
        return uid;
    }

    public void setUid(Long uid) {
        this.uid = uid;
    }

    public Long getPoints() {
        return points;
    }

    public void setPoints(Long points) {
        this.points = points;
    }

    public Long getCoinCents() {
        return coinCents;
    }

    public void setCoinCents(Long coinCents) {
        this.coinCents = coinCents;
    }
}
