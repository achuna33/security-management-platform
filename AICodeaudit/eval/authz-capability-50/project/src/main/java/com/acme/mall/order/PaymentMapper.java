package com.acme.mall.order;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

/**
 * 支付流水表。
 */
@Mapper
public interface PaymentMapper {

    @Insert("INSERT INTO payment_flow(pay_no, order_no, uid, amount_cents, channel, status, created_at)"
            + " VALUES(#{payNo}, #{orderNo}, #{uid}, #{amountCents}, #{channel}, 0, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insert(PaymentFlow flow);

    @Select("SELECT id, pay_no AS payNo, order_no AS orderNo, uid, amount_cents AS amountCents, channel, status,"
            + " sign, created_at AS createdAt, paid_at AS paidAt FROM payment_flow WHERE pay_no = #{payNo}")
    PaymentFlow findByPayNo(@Param("payNo") String payNo);

    @Select("SELECT COUNT(1) FROM payment_flow WHERE order_no = #{orderNo} AND status = 1")
    int countSuccessByOrderNo(@Param("orderNo") String orderNo);

    @Update("UPDATE payment_flow SET status = 1, sign = #{sign}, paid_at = NOW() WHERE pay_no = #{payNo}")
    int markPaid(@Param("payNo") String payNo, @Param("sign") String sign);
}
