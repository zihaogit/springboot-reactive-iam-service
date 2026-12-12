package com.example.springbootbasiclogin.entity;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.PersistenceCreator;
import org.springframework.data.annotation.Transient;
import org.springframework.data.domain.Persistable;
import org.springframework.data.relational.core.mapping.Column;
import org.springframework.data.relational.core.mapping.Table;

import java.time.ZonedDateTime;

@NoArgsConstructor
@Getter
@Setter
@Table("outbox_events")
public class OutboxEvent implements Persistable<String> {

    @Id
    @Column("id")
    private String id;

    @Column("aggregate_type")
    private String aggregateType;

    @Column("aggregate_id")
    private String aggregateId;

    @Column("event_type")
    private String eventType;

    @Column("topic")
    private String topic;

    @Column("partition_key")
    private String partitionKey;

    @Column("payload")
    private String payload;

    @Column("status")
    private String status;

    @Column("attempts")
    private int attempts;

    @Column("next_attempt_at")
    private ZonedDateTime nextAttemptAt;

    @Column("last_error")
    private String lastError;

    @Column("created_at")
    private ZonedDateTime createdAt;

    @Column("published_at")
    private ZonedDateTime publishedAt;

    @Transient
    private boolean newRecord = true;

    @PersistenceCreator
    public OutboxEvent(String id, String aggregateType, String aggregateId, String eventType,
                       String topic, String partitionKey, String payload, String status,
                       int attempts, ZonedDateTime nextAttemptAt, String lastError,
                       ZonedDateTime createdAt, ZonedDateTime publishedAt) {
        this.id = id;
        this.aggregateType = aggregateType;
        this.aggregateId = aggregateId;
        this.eventType = eventType;
        this.topic = topic;
        this.partitionKey = partitionKey;
        this.payload = payload;
        this.status = status;
        this.attempts = attempts;
        this.nextAttemptAt = nextAttemptAt;
        this.lastError = lastError;
        this.createdAt = createdAt;
        this.publishedAt = publishedAt;
        this.newRecord = false;
    }

    public static OutboxEvent pending(String id, String aggregateType, String aggregateId,
                                      String eventType, String topic, String partitionKey,
                                      String payload, ZonedDateTime now) {
        OutboxEvent event = new OutboxEvent();
        event.setId(id);
        event.setAggregateType(aggregateType);
        event.setAggregateId(aggregateId);
        event.setEventType(eventType);
        event.setTopic(topic);
        event.setPartitionKey(partitionKey);
        event.setPayload(payload);
        event.setStatus("PENDING");
        event.setAttempts(0);
        event.setNextAttemptAt(now);
        event.setCreatedAt(now);
        event.setNewRecord(true);
        return event;
    }

    @Override
    public String getId() {
        return id;
    }

    @Override
    public boolean isNew() {
        return newRecord;
    }
}
