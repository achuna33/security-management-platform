package com.acme.mall.promo;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

/**
 * 秒杀活动与购买记录。
 */
@Mapper
public interface SeckillMapper {

    @Select("SELECT id, title, product_id AS productId, price_cents AS priceCents, stock_qty AS stockQty,"
            + " start_time AS startTime, end_time AS endTime, status FROM seckill_activity WHERE id = #{id}")
    SeckillActivity findActivity(@Param("id") Long id);

    @Select("SELECT id, title, product_id AS productId, price_cents AS priceCents, stock_qty AS stockQty,"
            + " start_time AS startTime, end_time AS endTime, status FROM seckill_activity"
            + " WHERE status = 1 ORDER BY id DESC LIMIT 50")
    List<SeckillActivity> listOngoing();

    @Update("UPDATE seckill_activity SET stock_qty = stock_qty - 1 WHERE id = #{id}")
    int decreaseStock(@Param("id") Long id);

    @Insert("INSERT INTO seckill_claim(activity_id, uid, order_no, created_at) VALUES(#{activityId}, #{uid}, #{orderNo}, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insertClaim(SeckillClaim claim);

    @Select("SELECT id, activity_id AS activityId, uid, order_no AS orderNo, created_at AS createdAt"
            + " FROM seckill_claim WHERE uid = #{uid} ORDER BY id DESC LIMIT 50")
    List<SeckillClaim> listClaimsByUid(@Param("uid") Long uid);
}
