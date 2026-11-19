package com.acme.mall.order;

import org.apache.ibatis.annotations.Delete;
import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

/**
 * 购物车表。
 */
@Mapper
public interface CartMapper {

    @Select("SELECT id, uid, product_id AS productId, qty, checked FROM cart_item WHERE uid = #{uid} ORDER BY id DESC")
    List<CartItem> listByUid(@Param("uid") Long uid);

    @Insert("INSERT INTO cart_item(uid, product_id, qty, checked) VALUES(#{uid}, #{productId}, #{qty}, 1)")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insert(CartItem item);

    @Update("UPDATE cart_item SET qty = #{qty} WHERE id = #{id} AND uid = #{uid}")
    int updateQty(@Param("id") Long id, @Param("uid") Long uid, @Param("qty") int qty);

    @Delete("DELETE FROM cart_item WHERE id = #{id} AND uid = #{uid}")
    int deleteByIdAndUid(@Param("id") Long id, @Param("uid") Long uid);

    @Delete("DELETE FROM cart_item WHERE id = #{id}")
    int deleteById(@Param("id") Long id);

    @Select("SELECT COUNT(1) FROM cart_item WHERE uid = #{uid}")
    int countByUid(@Param("uid") Long uid);
}
