package com.acme.mall.member;

import org.apache.ibatis.annotations.Delete;
import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

/**
 * 会员动态表。
 */
@Mapper
public interface MomentMapper {

    @Insert("INSERT INTO moment(uid, content, visibility, created_at) VALUES(#{uid}, #{content}, #{visibility}, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insert(Moment moment);

    @Select("SELECT id, uid, content, visibility, created_at AS createdAt FROM moment WHERE id = #{id}")
    Moment findById(@Param("id") Long id);

    @Select("SELECT id, uid, content, visibility, created_at AS createdAt FROM moment"
            + " WHERE uid = #{uid} ORDER BY id DESC LIMIT #{size} OFFSET #{offset}")
    List<Moment> listByUid(@Param("uid") Long uid, @Param("offset") int offset, @Param("size") int size);

    @Select("SELECT id, uid, content, visibility, created_at AS createdAt FROM moment"
            + " WHERE visibility = 0 ORDER BY id DESC LIMIT #{size} OFFSET #{offset}")
    List<Moment> listPublic(@Param("offset") int offset, @Param("size") int size);

    @Delete("DELETE FROM moment WHERE id = #{id} AND uid = #{uid}")
    int deleteByIdAndUid(@Param("id") Long id, @Param("uid") Long uid);

    @Update("UPDATE moment SET visibility = #{visibility} WHERE id = #{id} AND uid = #{uid}")
    int updateVisibility(@Param("id") Long id, @Param("uid") Long uid, @Param("visibility") int visibility);
}
