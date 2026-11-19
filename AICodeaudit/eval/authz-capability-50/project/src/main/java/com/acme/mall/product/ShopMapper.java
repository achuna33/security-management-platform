package com.acme.mall.product;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

/**
 * 店铺表。
 */
@Mapper
public interface ShopMapper {

    @Select("SELECT shop_id AS shopId, shop_name AS shopName, owner_uid AS ownerUid,"
            + " tenant_code AS tenantCode, status, created_at AS createdAt FROM shop_info WHERE shop_id = #{shopId}")
    ShopInfo findByShopId(@Param("shopId") Long shopId);

    @Select("SELECT COUNT(1) FROM shop_info WHERE shop_id = #{shopId} AND owner_uid = #{uid}")
    int existsOwned(@Param("shopId") Long shopId, @Param("uid") Long uid);
}
