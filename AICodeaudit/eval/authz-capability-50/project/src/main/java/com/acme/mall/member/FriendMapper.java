package com.acme.mall.member;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

/**
 * 会员关系表。
 */
@Mapper
public interface FriendMapper {

    @Insert("INSERT INTO friend_relation(owner_id, peer_id, relation_type, created_at)"
            + " VALUES(#{ownerId}, #{peerId}, #{relationType}, NOW())")
    int insert(FriendRelation relation);

    /** 双向已确认好友 */
    @Select("SELECT COUNT(1) FROM friend_relation WHERE relation_type = 1"
            + " AND ((owner_id = #{left} AND peer_id = #{right}) OR (owner_id = #{right} AND peer_id = #{left}))")
    int existsConfirmedEither(@Param("left") Long left, @Param("right") Long right);

    /** 任意方向的关系记录（含单向关注与待确认申请） */
    @Select("SELECT COUNT(1) FROM friend_relation"
            + " WHERE (owner_id = #{left} AND peer_id = #{right}) OR (owner_id = #{right} AND peer_id = #{left})")
    int existsAnyRelation(@Param("left") Long left, @Param("right") Long right);

    @Select("SELECT id, owner_id AS ownerId, peer_id AS peerId, relation_type AS relationType,"
            + " created_at AS createdAt FROM friend_relation WHERE owner_id = #{uid} OR peer_id = #{uid} LIMIT 100")
    List<FriendRelation> listByUid(@Param("uid") Long uid);

    @Select("SELECT id, owner_id AS ownerId, peer_id AS peerId, relation_type AS relationType,"
            + " created_at AS createdAt FROM friend_relation WHERE id = #{id}")
    FriendRelation findById(@Param("id") Long id);

    @Update("UPDATE friend_relation SET relation_type = 1 WHERE id = #{id}")
    int confirmRelation(@Param("id") Long id);
}
