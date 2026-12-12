package com.example.springbootbasiclogin.entity;

import com.fasterxml.jackson.annotation.JsonIgnore;
import lombok.AllArgsConstructor;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.annotation.Version;
import org.springframework.data.relational.core.mapping.Column;
import org.springframework.data.relational.core.mapping.Table;

@NoArgsConstructor
@AllArgsConstructor
@Getter
@Setter
@EqualsAndHashCode(of = "id")
@Table(name="users")
public class Users {

    // define fields (thin DB projection; FusionAuth holds credentials & extended profile)
    @Id
    @Column("id")
    private int id;

    @JsonIgnore
    @Column("fusionauth_user_id")
    private String fusionAuthUserId;

    @Column("username")
    private String username;

    @Column("email")
    private String email;

    @Column("active")
    private boolean active;

    @Column("verified")
    private boolean verified;

    @CreatedDate
    @Column("created_at")
    private java.time.ZonedDateTime createdAt;

    @LastModifiedDate
    @Column("updated_at")
    private java.time.ZonedDateTime updatedAt;

    @Version
    @Column("version")
    private Long version;

    @Column("last_ciam_update_instant")
    private Long lastCiamUpdateInstant;
}