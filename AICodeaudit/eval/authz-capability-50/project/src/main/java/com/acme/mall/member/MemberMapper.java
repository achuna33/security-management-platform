package com.acme.mall.member;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

import java.util.List;

/**
 * 会员账号表。
 */
@Mapper
public interface MemberMapper {

    @Select("SELECT uid, username, mobile, email, password_hash AS passwordHash, role, shop_id AS shopId, status"
            + " FROM member WHERE username = #{username}")
    Member findByUsername(@Param("username") String username);

    @Select("SELECT uid, username, mobile, email, password_hash AS passwordHash, role, shop_id AS shopId, status"
            + " FROM member WHERE uid = #{uid}")
    Member findByUid(@Param("uid") Long uid);

    @Select("SELECT uid, username, mobile, email, password_hash AS passwordHash, role, shop_id AS shopId, status"
            + " FROM member WHERE username LIKE CONCAT('%', #{keyword}, '%') OR mobile LIKE CONCAT('%', #{keyword}, '%')"
            + " ORDER BY uid DESC LIMIT 100")
    List<Member> searchByKeyword(@Param("keyword") String keyword);

    @Select("SELECT uid, username, mobile, email, password_hash AS passwordHash, role, shop_id AS shopId, status"
            + " FROM member ORDER BY uid DESC LIMIT #{limit}")
    List<Member> listRecent(@Param("limit") int limit);

    @Select("SELECT uid, username, mobile, email, password_hash AS passwordHash, role, shop_id AS shopId, status"
            + " FROM member WHERE mobile = #{mobile} LIMIT 1")
    Member findByMobile(@Param("mobile") String mobile);

    @Update("UPDATE member SET password_hash = #{passwordHash} WHERE uid = #{uid}")
    int updatePasswordHash(@Param("uid") Long uid, @Param("passwordHash") String passwordHash);

    @Update("UPDATE member SET email = #{email} WHERE uid = #{uid}")
    int updateEmail(@Param("uid") Long uid, @Param("email") String email);

    @Update("UPDATE member SET mobile = #{mobile} WHERE uid = #{uid}")
    int updateMobile(@Param("uid") Long uid, @Param("mobile") String mobile);

    @Update("UPDATE member SET status = #{status} WHERE uid = #{uid}")
    int updateStatus(@Param("uid") Long uid, @Param("status") int status);

    @Update("UPDATE member SET newcomer_flag = #{flag} WHERE uid = #{uid}")
    int updateNewcomerFlag(@Param("uid") Long uid, @Param("flag") int flag);
}
