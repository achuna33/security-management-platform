package com.audit.model;

import javax.persistence.AttributeConverter;
import javax.persistence.Converter;

@Converter
public class UserStatusConverter implements AttributeConverter<User.UserStatus, String> {

    @Override
    public String convertToDatabaseColumn(User.UserStatus status) {
        return status != null ? status.name() : User.UserStatus.active.name();
    }

    @Override
    public User.UserStatus convertToEntityAttribute(String dbData) {
        if (dbData == null || dbData.trim().isEmpty()) {
            return User.UserStatus.active;
        }
        try {
            return User.UserStatus.valueOf(dbData.trim());
        } catch (IllegalArgumentException ex) {
            return User.UserStatus.active;
        }
    }
}
