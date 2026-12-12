package com.example.springbootbasiclogin.entity;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.springframework.data.annotation.Id;
import org.springframework.data.relational.core.mapping.Column;
import org.springframework.data.relational.core.mapping.Table;

import java.time.ZonedDateTime;

@NoArgsConstructor
@AllArgsConstructor
@Builder
@Getter
@Setter
@Table("security_audit_logs")
public class SecurityAuditLog {

    @Id
    @Column("id")
    private Long id;

    @Column("event_id")
    private String eventId;

    @Column("event_type")
    private String eventType;

    @Column("actor_id")
    private String actorId;

    @Column("actor_username")
    private String actorUsername;

    @Column("target_id")
    private String targetId;

    @Column("outcome")
    private String outcome;

    @Column("ip_address")
    private String ipAddress;

    @Column("trace_id")
    private String traceId;

    @Column("details_json")
    private String detailsJson;

    @Column("created_at")
    private ZonedDateTime createdAt;
}
