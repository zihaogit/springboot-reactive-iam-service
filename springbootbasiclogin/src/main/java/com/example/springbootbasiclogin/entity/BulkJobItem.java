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
@Table("bulk_job_items")
public class BulkJobItem {

    @Id
    @Column("id")
    private Long id;

    @Column("job_id")
    private String jobId;

    @Column("record_index")
    private int recordIndex;

    @Column("client_ref_id")
    private String clientRefId;

    @Column("username")
    private String username;

    @Column("email")
    private String email;

    @Column("status")
    private String status;

    @Column("attempts")
    private int attempts;

    @Column("error_field")
    private String errorField;

    @Column("error_message")
    private String errorMessage;

    @Column("updated_at")
    private ZonedDateTime updatedAt;
}
