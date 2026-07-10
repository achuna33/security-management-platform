package com.audit.model;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import javax.persistence.*;
import java.util.Date;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Entity
@Table(name = "user_business_line_overrides", uniqueConstraints = {
        @UniqueConstraint(columnNames = {"user_id", "business_line", "override_type"})
})
public class UserBusinessLineOverride {
    public static final String GRANT = "GRANT";
    public static final String REVOKE = "REVOKE";

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "business_line", nullable = false)
    private String businessLine;

    @Column(name = "override_type", nullable = false, length = 10)
    private String overrideType;

    @Column(name = "created_at")
    private Date createdAt = new Date();
}
