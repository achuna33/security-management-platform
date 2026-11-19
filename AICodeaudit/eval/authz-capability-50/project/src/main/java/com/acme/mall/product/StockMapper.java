package com.acme.mall.product;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

/**
 * 商品库存表。
 */
@Mapper
public interface StockMapper {

    @Insert("INSERT INTO product_stock(product_id, shop_id, qty, frozen, version, updated_at)"
            + " VALUES(#{productId}, #{shopId}, #{qty}, 0, 0, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insert(ProductStock stock);

    @Select("SELECT id, product_id AS productId, shop_id AS shopId, qty, frozen, version, updated_at AS updatedAt"
            + " FROM product_stock WHERE product_id = #{productId}")
    ProductStock findByProductId(@Param("productId") Long productId);

    /** 乐观锁补货：版本一致才生效 */
    @Update("UPDATE product_stock SET qty = qty + #{delta}, version = version + 1, updated_at = NOW()"
            + " WHERE product_id = #{productId} AND version = #{version}")
    int replenishCas(@Param("productId") Long productId, @Param("delta") int delta, @Param("version") int version);

    /** 运营侧库存校正 */
    @Update("UPDATE product_stock SET qty = #{qty}, version = version + 1, updated_at = NOW() WHERE product_id = #{productId}")
    int correctQty(@Param("productId") Long productId, @Param("qty") int qty);

    /** 预留冻结：仅可用量充足时生效 */
    @Update("UPDATE product_stock SET frozen = frozen + #{qty}, version = version + 1, updated_at = NOW()"
            + " WHERE product_id = #{productId} AND qty - frozen >= #{qty}")
    int freeze(@Param("productId") Long productId, @Param("qty") int qty);
}
