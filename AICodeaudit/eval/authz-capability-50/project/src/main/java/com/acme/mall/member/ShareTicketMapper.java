package com.acme.mall.member;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

/**
 * 动态分享凭证表。
 */
@Mapper
public interface ShareTicketMapper {

    @Insert("INSERT INTO moment_share_ticket(ticket, moment_id, creator_uid, scope, expire_at, revoked, created_at)"
            + " VALUES(#{ticket}, #{momentId}, #{creatorUid}, #{scope}, #{expireAt}, 0, NOW())")
    int insert(MomentShareTicket ticket);

    @Select("SELECT id, ticket, moment_id AS momentId, creator_uid AS creatorUid, scope, expire_at AS expireAt,"
            + " revoked, created_at AS createdAt FROM moment_share_ticket WHERE ticket = #{ticket} LIMIT 1")
    MomentShareTicket findByTicket(@Param("ticket") String ticket);

    @Select("SELECT id, ticket, moment_id AS momentId, creator_uid AS creatorUid, scope, expire_at AS expireAt,"
            + " revoked, created_at AS createdAt FROM moment_share_ticket WHERE creator_uid = #{uid} ORDER BY id DESC LIMIT 50")
    List<MomentShareTicket> listByCreator(@Param("uid") Long uid);

    @Update("UPDATE moment_share_ticket SET revoked = 1 WHERE ticket = #{ticket} AND creator_uid = #{uid}")
    int revokeByCreator(@Param("ticket") String ticket, @Param("uid") Long uid);
}
