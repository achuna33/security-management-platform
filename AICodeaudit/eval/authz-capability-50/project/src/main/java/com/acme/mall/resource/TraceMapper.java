package com.acme.mall.resource;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

import java.util.List;

/**
 * 会员操作留痕表。
 */
@Mapper
public interface TraceMapper {

    @Insert("INSERT INTO audit_trace(actor_uid, action, target, detail, ip, created_at)"
            + " VALUES(#{actorUid}, #{action}, #{target}, #{detail}, #{ip}, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insert(AuditTrace trace);

    @Select("SELECT id, actor_uid AS actorUid, action, target, detail, ip, created_at AS createdAt"
            + " FROM audit_trace WHERE (#{actorUid} IS NULL OR actor_uid = #{actorUid})"
            + " ORDER BY id DESC LIMIT #{size} OFFSET #{offset}")
    List<AuditTrace> page(@Param("actorUid") Long actorUid, @Param("offset") int offset, @Param("size") int size);

    @Select("SELECT id, actor_uid AS actorUid, action, target, detail, ip, created_at AS createdAt"
            + " FROM audit_trace WHERE id = #{id}")
    AuditTrace findById(@Param("id") Long id);
}
