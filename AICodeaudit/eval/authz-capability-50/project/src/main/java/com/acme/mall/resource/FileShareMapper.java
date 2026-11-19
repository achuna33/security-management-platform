package com.acme.mall.resource;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

/**
 * 文件分享凭证表。
 */
@Mapper
public interface FileShareMapper {

    @Insert("INSERT INTO file_share_ticket(ticket, file_key, creator_uid, scope_uid, expire_at, revoked, created_at)"
            + " VALUES(#{ticket}, #{fileKey}, #{creatorUid}, #{scopeUid}, #{expireAt}, 0, NOW())")
    int insert(FileShareTicket ticket);

    @Select("SELECT id, ticket, file_key AS fileKey, creator_uid AS creatorUid, scope_uid AS scopeUid,"
            + " expire_at AS expireAt, revoked, created_at AS createdAt FROM file_share_ticket WHERE ticket = #{ticket} LIMIT 1")
    FileShareTicket findByTicket(@Param("ticket") String ticket);

    @Update("UPDATE file_share_ticket SET revoked = 1 WHERE ticket = #{ticket} AND creator_uid = #{uid}")
    int revoke(@Param("ticket") String ticket, @Param("uid") Long uid);
}
