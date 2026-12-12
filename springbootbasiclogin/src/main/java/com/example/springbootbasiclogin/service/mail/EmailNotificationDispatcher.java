package com.example.springbootbasiclogin.service.mail;

import com.example.springbootbasiclogin.dto.mail.EmailNotificationMessage;
import reactor.core.publisher.Mono;

/**
 * Decouples outbound email delivery from synchronous HTTP request handling.
 * Under the Kafka profile, events are persisted into the Transactional Outbox and delivered asynchronously.
 * Under non-Kafka profiles, delivery is offloaded asynchronously onto boundedElastic.
 */
public interface EmailNotificationDispatcher {

    Mono<Void> dispatch(EmailNotificationMessage message);
}
