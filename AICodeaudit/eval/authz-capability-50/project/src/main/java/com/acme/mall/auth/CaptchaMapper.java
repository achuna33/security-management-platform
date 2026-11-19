package com.acme.mall.auth;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

/**
 * 短信验证码表。
 */
@Mapper
public interface CaptchaMapper {

    @Insert("INSERT INTO captcha_message(mobile, scene, code, expire_at, used_flag, created_at)"
            + " VALUES(#{mobile}, #{scene}, #{code}, #{expireAt}, 0, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insert(CaptchaMessage message);

    @Select("SELECT COUNT(1) FROM captcha_message WHERE mobile = #{mobile} AND created_at >= CURDATE()")
    int countTodayByMobile(@Param("mobile") String mobile);

    @Select("SELECT id, mobile, scene, code, expire_at AS expireAt, used_flag AS usedFlag, created_at AS createdAt"
            + " FROM captcha_message WHERE mobile = #{mobile} AND scene = #{scene} AND used_flag = 0"
            + " ORDER BY id DESC LIMIT 1")
    CaptchaMessage findLatestUnused(@Param("mobile") String mobile, @Param("scene") String scene);

    @Select("SELECT id, mobile, scene, code, expire_at AS expireAt, used_flag AS usedFlag, created_at AS createdAt"
            + " FROM captcha_message WHERE mobile = #{mobile} AND scene = #{scene}"
            + " ORDER BY id DESC LIMIT 1")
    CaptchaMessage findLatest(@Param("mobile") String mobile, @Param("scene") String scene);

    @Update("UPDATE captcha_message SET used_flag = 1 WHERE id = #{id}")
    int markUsed(@Param("id") Long id);
}
