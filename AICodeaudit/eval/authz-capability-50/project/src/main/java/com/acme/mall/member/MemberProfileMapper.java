package com.acme.mall.member;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;
import org.apache.ibatis.annotations.Update;

/**
 * 会员资料表。
 */
@Mapper
public interface MemberProfileMapper {

    @Select("SELECT uid, nickname, avatar, signature, gender, credit_score AS creditScore,"
            + " member_level AS memberLevel, birthday FROM member_profile WHERE uid = #{uid}")
    MemberProfile findByUid(@Param("uid") Long uid);

    @Update("UPDATE member_profile SET nickname = #{nickname}, avatar = #{avatar}, signature = #{signature},"
            + " gender = #{gender}, birthday = #{birthday}, credit_score = #{creditScore}, member_level = #{memberLevel}"
            + " WHERE uid = #{uid}")
    int updateProfile(MemberProfile profile);

    @Update("UPDATE member_profile SET nickname = #{nickname}, avatar = #{avatar}, signature = #{signature}"
            + " WHERE uid = #{uid}")
    int updateBasic(@Param("uid") Long uid, @Param("nickname") String nickname,
                    @Param("avatar") String avatar, @Param("signature") String signature);
}
