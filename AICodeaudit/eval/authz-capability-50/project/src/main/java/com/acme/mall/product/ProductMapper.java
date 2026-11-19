package com.acme.mall.product;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

/**
 * 商品表。
 */
@Mapper
public interface ProductMapper {

    @Insert("INSERT INTO product(shop_id, title, category, status, price_cents, cost_cents, description, created_at)"
            + " VALUES(#{shopId}, #{title}, #{category}, #{status}, #{priceCents}, #{costCents}, #{description}, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insert(Product product);

    @Select("SELECT id, shop_id AS shopId, title, category, status, price_cents AS priceCents,"
            + " cost_cents AS costCents, description, created_at AS createdAt FROM product WHERE id = #{id}")
    Product findById(@Param("id") Long id);

    @Select("SELECT id, shop_id AS shopId, title, category, status, price_cents AS priceCents,"
            + " cost_cents AS costCents, description, created_at AS createdAt FROM product"
            + " WHERE status = 1 AND category = #{category} ORDER BY id DESC LIMIT #{size} OFFSET #{offset}")
    List<Product> findOnSaleByCategory(@Param("category") String category,
                                       @Param("offset") int offset, @Param("size") int size);

    @Select("SELECT id, shop_id AS shopId, title, category, status, price_cents AS priceCents,"
            + " cost_cents AS costCents, description, created_at AS createdAt FROM product"
            + " WHERE shop_id = #{shopId} ORDER BY id DESC LIMIT 500")
    List<Product> listByShop(@Param("shopId") Long shopId);

    @Select("SELECT id, shop_id AS shopId, title, category, status, price_cents AS priceCents,"
            + " cost_cents AS costCents, description, created_at AS createdAt FROM product"
            + " WHERE shop_id = #{shopId} AND title LIKE CONCAT('%', #{keyword}, '%') ORDER BY id DESC LIMIT 500")
    List<Product> searchByShop(@Param("shopId") Long shopId, @Param("keyword") String keyword);

    @Update("UPDATE product SET price_cents = #{priceCents} WHERE id = #{id}")
    int updatePrice(@Param("id") Long id, @Param("priceCents") long priceCents);

    @Update("UPDATE product SET status = #{status} WHERE id = #{id}")
    int updateStatus(@Param("id") Long id, @Param("status") int status);

    @Update("UPDATE product SET status = #{status} WHERE id = #{id} AND shop_id = #{shopId}")
    int updateStatusByShop(@Param("id") Long id, @Param("shopId") Long shopId, @Param("status") int status);

    @Select("SELECT COUNT(1) FROM product WHERE shop_id = #{shopId} AND status = 1")
    int countOnSaleByShop(@Param("shopId") Long shopId);

    @Select("SELECT COUNT(1) FROM product WHERE shop_id = #{shopId}")
    int countByShop(@Param("shopId") Long shopId);
}
