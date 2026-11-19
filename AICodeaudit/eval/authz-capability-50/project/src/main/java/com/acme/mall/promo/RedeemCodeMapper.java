package com.acme.mall.promo;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

/**
 * 一次性兑换码表。
 */
@Mapper
public interface RedeemCodeMapper {

    @Select("SELECT id, code, batch_no AS batchNo, amount_cents AS amountCents, used_flag AS usedFlag,"
            + " used_uid AS usedUid, used_at AS usedAt FROM redeem_code WHERE code = #{code}")
    RedeemCode findByCode(@Param("code") String code);

    @Update("UPDATE redeem_code SET used_flag = 1, used_uid = #{uid}, used_at = NOW() WHERE code = #{code}")
    int markUsed(@Param("code") String code, @Param("uid") Long uid);
}
