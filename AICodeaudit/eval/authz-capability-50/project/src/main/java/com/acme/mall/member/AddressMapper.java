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
 * 收货地址表。
 */
@Mapper
public interface AddressMapper {

    @Select("SELECT id, uid, receiver, phone, province, city, district, detail, is_default AS isDefault"
            + " FROM receiver_address WHERE uid = #{uid} ORDER BY is_default DESC, id DESC")
    List<ReceiverAddress> findByUid(@Param("uid") Long uid);

    @Select("SELECT id, uid, receiver, phone, province, city, district, detail, is_default AS isDefault"
            + " FROM receiver_address WHERE id = #{id}")
    ReceiverAddress findById(@Param("id") Long id);

    @Insert("INSERT INTO receiver_address(uid, receiver, phone, province, city, district, detail, is_default)"
            + " VALUES(#{uid}, #{receiver}, #{phone}, #{province}, #{city}, #{district}, #{detail}, #{isDefault})")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insert(ReceiverAddress address);

    @Update("UPDATE receiver_address SET receiver = #{receiver}, phone = #{phone}, province = #{province},"
            + " city = #{city}, district = #{district}, detail = #{detail} WHERE id = #{id}")
    int update(ReceiverAddress address);

    @Delete("DELETE FROM receiver_address WHERE id = #{id}")
    int deleteById(@Param("id") Long id);

    @Delete("DELETE FROM receiver_address WHERE id = #{id} AND uid = #{uid}")
    int deleteByIdAndUid(@Param("id") Long id, @Param("uid") Long uid);

    @Update("UPDATE receiver_address SET is_default = 0 WHERE uid = #{uid}")
    int clearDefault(@Param("uid") Long uid);

    @Update("UPDATE receiver_address SET is_default = 1 WHERE id = #{id} AND uid = #{uid}")
    int markDefault(@Param("id") Long id, @Param("uid") Long uid);
}
