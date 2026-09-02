package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class AuthDto {
    private String token;
    private String refreshToken;
    /** Access token lifetime in seconds */
    private long expiresIn;
    private boolean forcePasswordChange;
}
