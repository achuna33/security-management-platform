package com.audit.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import javax.persistence.*;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.List;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "users")
public class User implements UserDetails {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    private String username;

    @Column(name = "employee_no", length = 64)
    private String employeeNo;

    private String email;
    
    @JsonProperty(access = JsonProperty.Access.WRITE_ONLY)
    private String password;
    
    private String role;

    @Convert(converter = UserStatusConverter.class)
    @Column(nullable = false)
    private UserStatus status = UserStatus.active;

    @Column(name = "force_password_change", nullable = false, columnDefinition = "TINYINT(1) DEFAULT 0")
    private Boolean forcePasswordChange;
    
    @CreatedDate
    private Date createdAt;

    public enum UserStatus {
        active, inactive
    }
    
    @LastModifiedDate
    private Date updatedAt;
    
    @OneToMany(mappedBy = "user", cascade = CascadeType.ALL, fetch = FetchType.EAGER)
    private List<UserPermission> permissions;


    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        List<GrantedAuthority> authorities = new ArrayList<>();
        // 添加角色权限
        if (role != null) {
            authorities.add(new SimpleGrantedAuthority("ROLE_" + role.toUpperCase()));
        } else {
            authorities.add(new SimpleGrantedAuthority("ROLE_USER")); // 默认角色
        }
        
        // 添加具体权限
        if (permissions != null && !permissions.isEmpty()) {
            for (UserPermission userPermission : permissions) {
                if (userPermission != null && userPermission.getPermission() != null) {
                    String permissionCode = userPermission.getPermission().getCode();
                    if (permissionCode != null) {
                        authorities.add(new SimpleGrantedAuthority("PERMISSION_" + permissionCode.toUpperCase()));
                    }
                }
            }
        }
        
        return authorities;
    }

    @Override
    public String getPassword() {
        return password;
    }

    @Override
    public String getUsername() {
        return username;
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        return true;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return status == null || status == UserStatus.active;
    }
}
