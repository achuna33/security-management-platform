package com.acme.mall.member;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

/**
 * 钱包账户与账单表。
 */
@Mapper
public interface WalletMapper {

    @Select("SELECT uid, balance_cents AS balanceCents, pending_in_cents AS pendingInCents"
            + " FROM wallet_account WHERE uid = #{uid}")
    WalletAccount findAccount(@Param("uid") Long uid);

    @Update("UPDATE wallet_account SET balance_cents = balance_cents + #{deltaCents} WHERE uid = #{uid}")
    int adjustBalance(@Param("uid") Long uid, @Param("deltaCents") long deltaCents);

    @Insert("INSERT INTO wallet_flow(uid, direction, amount_cents, biz_type, biz_no, remark, created_at)"
            + " VALUES(#{uid}, #{direction}, #{amountCents}, #{bizType}, #{bizNo}, #{remark}, NOW())")
    int insertFlow(WalletFlow flow);

    @Select("SELECT id, uid, direction, amount_cents AS amountCents, biz_type AS bizType, biz_no AS bizNo,"
            + " remark, created_at AS createdAt FROM wallet_flow WHERE uid = #{uid} ORDER BY id DESC LIMIT #{size} OFFSET #{offset}")
    List<WalletFlow> listFlows(@Param("uid") Long uid, @Param("offset") int offset, @Param("size") int size);

    @Select("SELECT COUNT(1) FROM wallet_flow WHERE uid = #{uid}")
    int countFlows(@Param("uid") Long uid);
}
