package com.acme.mall.promo;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

/**
 * 优惠券模板与发放记录。
 */
@Mapper
public interface CouponMapper {

    @Insert("INSERT INTO coupon_template(shop_id, title, deduct_cents, min_spend_cents, quota_per_user,"
            + " claim_start_at, claim_end_at, status, deleted) VALUES(#{shopId}, #{title}, #{deductCents},"
            + " #{minSpendCents}, #{quotaPerUser}, #{claimStartAt}, #{claimEndAt}, #{status}, 0)")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insertTemplate(CouponTemplate template);

    @Select("SELECT id, shop_id AS shopId, title, deduct_cents AS deductCents, min_spend_cents AS minSpendCents,"
            + " quota_per_user AS quotaPerUser, claim_start_at AS claimStartAt, claim_end_at AS claimEndAt,"
            + " status, deleted FROM coupon_template WHERE id = #{id}")
    CouponTemplate findTemplate(@Param("id") Long id);

    @Select("SELECT id, shop_id AS shopId, title, deduct_cents AS deductCents, min_spend_cents AS minSpendCents,"
            + " quota_per_user AS quotaPerUser, claim_start_at AS claimStartAt, claim_end_at AS claimEndAt,"
            + " status, deleted FROM coupon_template WHERE status = 1 AND deleted = 0 ORDER BY id DESC LIMIT 100")
    List<CouponTemplate> listActiveTemplates();

    @Select("SELECT id, shop_id AS shopId, title, deduct_cents AS deductCents, min_spend_cents AS minSpendCents,"
            + " quota_per_user AS quotaPerUser, claim_start_at AS claimStartAt, claim_end_at AS claimEndAt,"
            + " status, deleted FROM coupon_template WHERE shop_id = #{shopId} AND deleted = 0 ORDER BY id DESC")
    List<CouponTemplate> listTemplatesByShop(@Param("shopId") Long shopId);

    @Insert("INSERT INTO coupon_grant(coupon_id, uid, status, granted_at) VALUES(#{couponId}, #{uid}, 0, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insertGrant(@Param("couponId") Long couponId, @Param("uid") Long uid);

    @Select("SELECT COUNT(1) FROM coupon_grant WHERE coupon_id = #{couponId} AND uid = #{uid}")
    int countGrantByUid(@Param("couponId") Long couponId, @Param("uid") Long uid);

    @Select("SELECT id, coupon_id AS couponId, uid, status, used_order_no AS usedOrderNo,"
            + " granted_at AS grantedAt, used_at AS usedAt FROM coupon_grant WHERE id = #{id}")
    CouponGrant findGrantById(@Param("id") Long id);

    @Select("SELECT id, coupon_id AS couponId, uid, status, used_order_no AS usedOrderNo,"
            + " granted_at AS grantedAt, used_at AS usedAt FROM coupon_grant WHERE uid = #{uid} ORDER BY id DESC LIMIT 100")
    List<CouponGrant> listGrantsByUid(@Param("uid") Long uid);

    @Update("UPDATE coupon_grant SET status = 1, used_order_no = #{orderNo}, used_at = NOW() WHERE id = #{id}")
    int markGrantUsed(@Param("id") Long id, @Param("orderNo") String orderNo);

    @Update("UPDATE coupon_template SET deleted = 1 WHERE id = #{id}")
    int markTemplateDeleted(@Param("id") Long id);
}
