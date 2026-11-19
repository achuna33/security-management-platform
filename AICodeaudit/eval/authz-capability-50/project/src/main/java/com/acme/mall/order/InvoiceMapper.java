package com.acme.mall.order;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.List;

/**
 * 发票表。
 */
@Mapper
public interface InvoiceMapper {

    @Insert("INSERT INTO invoice(order_no, uid, title_type, title, amount_cents, file_key, created_at)"
            + " VALUES(#{orderNo}, #{uid}, #{titleType}, #{title}, #{amountCents}, #{fileKey}, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insert(Invoice invoice);

    @Select("SELECT id, order_no AS orderNo, uid, title_type AS titleType, title, amount_cents AS amountCents,"
            + " file_key AS fileKey, created_at AS createdAt FROM invoice WHERE id = #{id}")
    Invoice findById(@Param("id") Long id);

    @Select("SELECT id, order_no AS orderNo, uid, title_type AS titleType, title, amount_cents AS amountCents,"
            + " file_key AS fileKey, created_at AS createdAt FROM invoice WHERE uid = #{uid} ORDER BY id DESC LIMIT 50")
    List<Invoice> listByUid(@Param("uid") Long uid);
}
