package com.audit.dto;

import javax.validation.constraints.Email;
import javax.validation.constraints.NotEmpty;
import javax.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class RegisterRequestDto {
    @NotEmpty(message = "Username is required")
    private String username;
    
    @NotEmpty(message = "Email is required")
    @Email(message = "Please include a valid email")
    private String email;
    
    @NotEmpty(message = "Password is required")
    @Size(min = 6, message = "Please enter a password with 6 or more characters")
    private String password;
    
    private String role;
}