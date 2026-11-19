package com.acme.mall.order;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

/**
 * 订单主表。
 */
@Mapper
public interface OrderMapper {

    @Insert("INSERT INTO order_main(order_no, uid, shop_id, status, items_json, item_total_cents, discount_cents,"
            + " payable_cents, paid_cents, refunded_cents, receiver_name, receiver_phone, address_text, created_at)"
            + " VALUES(#{orderNo}, #{uid}, #{shopId}, #{status}, #{itemsJson}, #{itemTotalCents}, #{discountCents},"
            + " #{payableCents}, 0, 0, #{receiverName}, #{receiverPhone}, #{addressText}, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insert(OrderMain order);

    @Select("SELECT id, order_no AS orderNo, uid, shop_id AS shopId, status, items_json AS itemsJson,"
            + " item_total_cents AS itemTotalCents, discount_cents AS discountCents, payable_cents AS payableCents,"
            + " paid_cents AS paidCents, refunded_cents AS refundedCents, receiver_name AS receiverName,"
            + " receiver_phone AS receiverPhone, address_text AS addressText, created_at AS createdAt,"
            + " paid_at AS paidAt FROM order_main WHERE order_no = #{orderNo}")
    OrderMain findByOrderNo(@Param("orderNo") String orderNo);

    @Select("SELECT id, order_no AS orderNo, uid, shop_id AS shopId, status, items_json AS itemsJson,"
            + " item_total_cents AS itemTotalCents, discount_cents AS discountCents, payable_cents AS payableCents,"
            + " paid_cents AS paidCents, refunded_cents AS refundedCents, receiver_name AS receiverName,"
            + " receiver_phone AS receiverPhone, address_text AS addressText, created_at AS createdAt,"
            + " paid_at AS paidAt FROM order_main WHERE id = #{id}")
    OrderMain findById(@Param("id") Long id);

    @Select("SELECT id, order_no AS orderNo, uid, shop_id AS shopId, status, items_json AS itemsJson,"
            + " item_total_cents AS itemTotalCents, discount_cents AS discountCents, payable_cents AS payableCents,"
            + " paid_cents AS paidCents, refunded_cents AS refundedCents, receiver_name AS receiverName,"
            + " receiver_phone AS receiverPhone, address_text AS addressText, created_at AS createdAt,"
            + " paid_at AS paidAt FROM order_main WHERE uid = #{uid} ORDER BY id DESC LIMIT #{size} OFFSET #{offset}")
    List<OrderMain> listByUid(@Param("uid") Long uid, @Param("offset") int offset, @Param("size") int size);

    @Select("SELECT o.id, o.order_no AS orderNo, o.uid, o.shop_id AS shopId, o.status, o.items_json AS itemsJson,"
            + " o.item_total_cents AS itemTotalCents, o.discount_cents AS discountCents, o.payable_cents AS payableCents,"
            + " o.paid_cents AS paidCents, o.refunded_cents AS refundedCents, o.receiver_name AS receiverName,"
            + " o.receiver_phone AS receiverPhone, o.address_text AS addressText, o.created_at AS createdAt,"
            + " o.paid_at AS paidAt FROM order_main o JOIN member m ON o.uid = m.uid"
            + " WHERE m.mobile = #{buyerPhone} ORDER BY o.id DESC LIMIT #{size} OFFSET #{offset}")
    List<OrderMain> searchByBuyerPhone(@Param("buyerPhone") String buyerPhone,
                                       @Param("offset") int offset, @Param("size") int size);

    @Select("SELECT id, order_no AS orderNo, uid, shop_id AS shopId, status, items_json AS itemsJson,"
            + " item_total_cents AS itemTotalCents, discount_cents AS discountCents, payable_cents AS payableCents,"
            + " paid_cents AS paidCents, refunded_cents AS refundedCents, receiver_name AS receiverName,"
            + " receiver_phone AS receiverPhone, address_text AS addressText, created_at AS createdAt,"
            + " paid_at AS paidAt FROM order_main ORDER BY id DESC LIMIT #{size} OFFSET #{offset}")
    List<OrderMain> listRecent(@Param("offset") int offset, @Param("size") int size);

    @Select("SELECT COUNT(1) FROM order_main")
    long countAll();

    @Update("UPDATE order_main SET status = #{status} WHERE id = #{id}")
    int updateStatus(@Param("id") Long id, @Param("status") int status);

    @Update("UPDATE order_main SET paid_cents = paid_cents + #{amountCents}, paid_at = NOW(), status = 20 WHERE order_no = #{orderNo}")
    int markPaid(@Param("orderNo") String orderNo, @Param("amountCents") long amountCents);

    @Update("UPDATE order_main SET refunded_cents = refunded_cents + #{amountCents} WHERE order_no = #{orderNo}")
    int addRefunded(@Param("orderNo") String orderNo, @Param("amountCents") long amountCents);

    @Update("UPDATE order_main SET receiver_name = #{receiverName}, receiver_phone = #{receiverPhone},"
            + " address_text = #{addressText} WHERE order_no = #{orderNo}")
    int updateAddressSnapshot(@Param("orderNo") String orderNo, @Param("receiverName") String receiverName,
                              @Param("receiverPhone") String receiverPhone, @Param("addressText") String addressText);
}
