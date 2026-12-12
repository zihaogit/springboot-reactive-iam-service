package com.example.springbootbasiclogin.service.bulk;

import com.example.springbootbasiclogin.dto.bulk.BulkJobMessage;
import com.example.springbootbasiclogin.dto.bulk.BulkRegisterRequest;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;
import reactor.core.Disposable;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Sinks;
import reactor.core.scheduler.Schedulers;
import reactor.util.concurrent.Queues;

/**
 * Bounded in-memory reactive fallback queue (active only under {@code !kafka} profile)
 * with graceful shutdown disposal and bounded backpressure buffer to prevent OOM.
 */
@Slf4j
@Component
@Profile("!kafka")
@RequiredArgsConstructor
public class InMemoryBulkJobProducer implements BulkJobProducer {

    private static final int MAX_BUFFERED_JOBS = 256;

    private final BulkJobProcessor bulkJobProcessor;
    private final Sinks.Many<BulkJobMessage> sink = Sinks.many()
            .unicast()
            .onBackpressureBuffer(Queues.<BulkJobMessage>get(MAX_BUFFERED_JOBS).get());
    private Disposable workerSubscription;

    @PostConstruct
    public void startWorker() {
        this.workerSubscription = sink.asFlux()
                .publishOn(Schedulers.boundedElastic())
                .concatMap(message -> {
                    log.info("In-memory worker received bulk job: {}", message.getJobId());
                    return bulkJobProcessor.processJob(message.getJobId(), message.getRequest())
                            .onErrorResume(e -> {
                                log.error("Error processing in-memory bulk job {}", message.getJobId(), e);
                                return Mono.empty();
                            });
                })
                .subscribe();
    }

    @PreDestroy
    public void stopWorker() {
        sink.tryEmitComplete();
        if (workerSubscription != null && !workerSubscription.isDisposed()) {
            workerSubscription.dispose();
            log.info("Gracefully disposed in-memory bulk job worker");
        }
    }

    @Override
    public Mono<Void> sendJob(String jobId, BulkRegisterRequest request, String submittedBy) {
        return Mono.fromRunnable(() -> {
            BulkJobMessage message = new BulkJobMessage(jobId, request, submittedBy);
            Sinks.EmitResult result = sink.tryEmitNext(message);
            if (result.isFailure()) {
                log.error("Failed to enqueue bulk job {} to bounded in-memory queue: {}", jobId, result);
                throw new IllegalStateException("In-memory bulk queue saturated or closed: " + result);
            }
            log.info("Enqueued bulk job {} to bounded in-memory queue", jobId);
        });
    }
}
