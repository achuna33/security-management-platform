package com.acme.mall.resource;

import org.apache.ibatis.annotations.Insert;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Options;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Select;

/**
 * 文件对象登记表。
 */
@Mapper
public interface FileMapper {

    @Insert("INSERT INTO file_object(file_key, file_name, content_type, size_bytes, owner_uid, scene, created_at)"
            + " VALUES(#{fileKey}, #{fileName}, #{contentType}, #{sizeBytes}, #{ownerUid}, #{scene}, NOW())")
    @Options(useGeneratedKeys = true, keyProperty = "id")
    int insert(FileObject fileObject);

    @Select("SELECT id, file_key AS fileKey, file_name AS fileName, content_type AS contentType,"
            + " size_bytes AS sizeBytes, owner_uid AS ownerUid, scene, created_at AS createdAt"
            + " FROM file_object WHERE file_key = #{fileKey} LIMIT 1")
    FileObject findByKey(@Param("fileKey") String fileKey);
}
