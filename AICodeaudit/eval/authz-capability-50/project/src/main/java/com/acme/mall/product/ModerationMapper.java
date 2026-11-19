package com.acme.mall.product;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

/**
 * 商品审核任务表。
 */
@Mapper
public interface ModerationMapper {

    @Insert("INSERT INTO moderation_task(product_id, submitter_uid, status, note, created_at)"
            + " VALUES(#{productId}, #{submitterUid}, 0, #{note}, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insert(ModerationTask task);

    @Select("SELECT id, product_id AS productId, submitter_uid AS submitterUid, status, note,"
            + " created_at AS createdAt FROM moderation_task WHERE status = 0 ORDER BY id DESC LIMIT #{size} OFFSET #{offset}")
    List<ModerationTask> pagePending(@Param("offset") int offset, @Param("size") int size);

    @Select("SELECT COUNT(1) FROM moderation_task WHERE status = 0")
    int countPending();

    @Select("SELECT id, product_id AS productId, submitter_uid AS submitterUid, status, note,"
            + " created_at AS createdAt FROM moderation_task WHERE product_id = #{productId} ORDER BY id DESC LIMIT 20")
    List<ModerationTask> listByProduct(@Param("productId") Long productId);

    @Update("UPDATE moderation_task SET status = #{status}, note = #{note} WHERE id = #{id}")
    int updateStatus(@Param("id") Long id, @Param("status") int status, @Param("note") String note);

    @Select("SELECT COUNT(1) FROM moderation_task WHERE status = 0 AND product_id IN"
            + " (SELECT id FROM product WHERE shop_id = #{shopId})")
    int countPendingByShop(@Param("shopId") Long shopId);
}
