package com.acme.mall.promo;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

/**
 * 积分与金币账户、流水。
 */
@Mapper
public interface PointsMapper {

    @Select("SELECT uid, points, coin_cents AS coinCents FROM points_account WHERE uid = #{uid}")
    PointsAccount findAccount(@Param("uid") Long uid);

    @Update("UPDATE points_account SET points = points + #{amount} WHERE uid = #{uid}")
    int creditPoints(@Param("uid") Long uid, @Param("amount") long amount);

    @Update("UPDATE points_account SET points = points - #{amount} WHERE uid = #{uid}")
    int deductPoints(@Param("uid") Long uid, @Param("amount") long amount);

    @Update("UPDATE points_account SET coin_cents = coin_cents + #{amount} WHERE uid = #{uid}")
    int creditCoin(@Param("uid") Long uid, @Param("amount") long amount);

    @Update("UPDATE points_account SET coin_cents = coin_cents - #{amount} WHERE uid = #{uid}")
    int deductCoin(@Param("uid") Long uid, @Param("amount") long amount);

    @Insert("INSERT INTO points_flow(uid, asset_type, direction, amount, biz_type, biz_no, created_at)"
            + " VALUES(#{uid}, #{assetType}, #{direction}, #{amount}, #{bizType}, #{bizNo}, NOW())")
    int insertFlow(PointsFlow flow);

    @Select("SELECT COUNT(1) FROM points_flow WHERE uid = #{uid} AND biz_type = 'DAILY_SIGN' AND created_at >= CURDATE()")
    int countTodaySign(@Param("uid") Long uid);
}
