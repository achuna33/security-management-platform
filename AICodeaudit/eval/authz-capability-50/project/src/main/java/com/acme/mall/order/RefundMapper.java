package com.acme.mall.order;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

/**
 * 售后单表。
 */
@Mapper
public interface RefundMapper {

    @Insert("INSERT INTO refund_case(ticket_no, order_no, uid, amount_cents, reason, status, created_at)"
            + " VALUES(#{ticketNo}, #{orderNo}, #{uid}, #{amountCents}, #{reason}, 0, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insert(RefundCase refundCase);

    @Select("SELECT id, ticket_no AS ticketNo, order_no AS orderNo, uid, amount_cents AS amountCents, reason,"
            + " status, created_at AS createdAt, decided_at AS decidedAt FROM refund_case WHERE id = #{id}")
    RefundCase findById(@Param("id") Long id);

    @Select("SELECT id, ticket_no AS ticketNo, order_no AS orderNo, uid, amount_cents AS amountCents, reason,"
            + " status, created_at AS createdAt, decided_at AS decidedAt FROM refund_case WHERE ticket_no = #{ticketNo}")
    RefundCase findByTicketNo(@Param("ticketNo") String ticketNo);

    @Select("SELECT id, ticket_no AS ticketNo, order_no AS orderNo, uid, amount_cents AS amountCents, reason,"
            + " status, created_at AS createdAt, decided_at AS decidedAt FROM refund_case WHERE uid = #{uid}"
            + " ORDER BY id DESC LIMIT 50")
    List<RefundCase> listByUid(@Param("uid") Long uid);

    @Select("SELECT id, ticket_no AS ticketNo, order_no AS orderNo, uid, amount_cents AS amountCents, reason,"
            + " status, created_at AS createdAt, decided_at AS decidedAt FROM refund_case WHERE status = #{status}"
            + " ORDER BY id DESC LIMIT #{size} OFFSET #{offset}")
    List<RefundCase> pageByStatus(@Param("status") int status, @Param("offset") int offset, @Param("size") int size);

    @Select("SELECT COUNT(1) FROM refund_case")
    long countAll();

    @Update("UPDATE refund_case SET status = #{status}, decided_at = NOW() WHERE id = #{id}")
    int updateStatus(@Param("id") Long id, @Param("status") int status);
}
