package com.example.springbootbasiclogin.service.bulk;

import com.example.springbootbasiclogin.constant.AuthResponseCode;
import com.example.springbootbasiclogin.constant.BulkJobStatus;
import com.example.springbootbasiclogin.dto.bulk.BulkRegisterItem;
import com.example.springbootbasiclogin.dto.bulk.BulkRegisterRequest;
import com.example.springbootbasiclogin.entity.BulkJob;
import com.example.springbootbasiclogin.entity.BulkJobErrorEntity;
import com.example.springbootbasiclogin.entity.Users;
import com.example.springbootbasiclogin.exception.CustomException;
import com.example.springbootbasiclogin.helper.RoleSyncHelper;
import com.example.springbootbasiclogin.helper.UserStubSyncHelper;
import com.example.springbootbasiclogin.repo.BulkJobErrorRepository;
import com.example.springbootbasiclogin.repo.BulkJobRepository;
import com.example.springbootbasiclogin.repo.UserRepository;
import com.example.springbootbasiclogin.service.fusionauth.FusionAuthUserService;
import com.example.springbootbasiclogin.util.SanitizeUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.ZonedDateTime;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

@Slf4j
@Service
@RequiredArgsConstructor
public class BulkJobProcessor {

    private static final int BULK_CONCURRENCY = 8;

    private final BulkJobRepository bulkJobRepository;
    private final BulkJobErrorRepository bulkJobErrorRepository;
    private final UserRepository userRepository;
    private final FusionAuthUserService fusionAuthUserService;
    private final UserStubSyncHelper userStubSyncHelper;
    private final RoleSyncHelper roleSyncHelper;

    public Mono<BulkJob> processJob(String jobId, BulkRegisterRequest request) {
        log.info("Starting processing for bulk job {}", SanitizeUtil.forLog(jobId));

        return bulkJobRepository.findById(jobId)
                .flatMap(job -> {
                    job.setStatus(BulkJobStatus.PROCESSING.name());
                    return bulkJobRepository.save(job);
                })
                .flatMap(job -> {
                    boolean continueOnError = request.getOptions() != null && request.getOptions().isContinueOnError();
                    List<BulkRegisterItem> records = request.getRecords();

                    List<String> usernames = records.stream()
                            .map(BulkRegisterItem::getUsername)
                            .filter(u -> u != null && !u.isBlank())
                            .distinct()
                            .toList();
                    List<String> emails = records.stream()
                            .map(BulkRegisterItem::getEmail)
                            .filter(e -> e != null && !e.isBlank())
                            .distinct()
                            .toList();

                    Mono<Set<String>> existingUsernamesMono = usernames.isEmpty()
                            ? Mono.just(Set.of())
                            : userRepository.findAllByUsernameIn(usernames)
                                    .map(Users::getUsername)
                                    .collect(Collectors.toSet());
                    Mono<Set<String>> existingEmailsMono = emails.isEmpty()
                            ? Mono.just(Set.of())
                            : userRepository.findAllByEmailIn(emails)
                                    .map(Users::getEmail)
                                    .collect(Collectors.toSet());

                    return Mono.zip(existingUsernamesMono, existingEmailsMono)
                            .flatMap(tuple -> {
                                Set<String> takenUsernames = ConcurrentHashMap.newKeySet();
                                takenUsernames.addAll(tuple.getT1());
                                Set<String> takenEmails = ConcurrentHashMap.newKeySet();
                                takenEmails.addAll(tuple.getT2());

                                AtomicInteger successCount = new AtomicInteger(0);
                                AtomicInteger failCount = new AtomicInteger(0);
                                AtomicBoolean stopProcessing = new AtomicBoolean(false);

                                Flux<Integer> indices = Flux.range(0, records.size());
                                Flux<Void> processing = continueOnError
                                        ? indices.flatMap(index -> executeRecord(
                                                jobId, index, records.get(index), takenUsernames, takenEmails,
                                                true, successCount, failCount, stopProcessing), BULK_CONCURRENCY)
                                        : indices.concatMap(index -> executeRecord(
                                                jobId, index, records.get(index), takenUsernames, takenEmails,
                                                false, successCount, failCount, stopProcessing));

                                return processing.then(Mono.defer(() -> {
                                    int totalSuccess = successCount.get();
                                    int totalFail = failCount.get();

                                    String finalStatus;
                                    if (totalFail == 0) {
                                        finalStatus = BulkJobStatus.COMPLETED.name();
                                    } else if (totalSuccess > 0) {
                                        finalStatus = BulkJobStatus.PARTIALLY_COMPLETED.name();
                                    } else {
                                        finalStatus = BulkJobStatus.FAILED.name();
                                    }

                                    job.setStatus(finalStatus);
                                    job.setSuccessCount(totalSuccess);
                                    job.setFailCount(totalFail);
                                    job.setCompletedAt(ZonedDateTime.now());

                                    log.info("Bulk job {} finished: status={}, success={}, failed={}",
                                            SanitizeUtil.forLog(jobId), finalStatus, totalSuccess, totalFail);
                                    return bulkJobRepository.save(job);
                                }));
                            });
                });
    }

    private Mono<Void> executeRecord(
            String jobId,
            int index,
            BulkRegisterItem item,
            Set<String> takenUsernames,
            Set<String> takenEmails,
            boolean continueOnError,
            AtomicInteger successCount,
            AtomicInteger failCount,
            AtomicBoolean stopProcessing) {
        if (stopProcessing.get()) {
            return Mono.empty();
        }
        return processRecord(item, takenUsernames, takenEmails)
                .doOnSuccess(v -> successCount.incrementAndGet())
                .onErrorResume(e -> {
                    failCount.incrementAndGet();
                    if (!continueOnError) {
                        stopProcessing.set(true);
                    }
                    return recordError(jobId, index, item, e);
                });
    }

    private Mono<Void> processRecord(
            BulkRegisterItem item,
            Set<String> takenUsernames,
            Set<String> takenEmails) {
        if (!takenUsernames.add(item.getUsername())) {
            return Mono.error(new IllegalArgumentException("Username '" + item.getUsername() + "' already exists"));
        }
        if (!takenEmails.add(item.getEmail())) {
            takenUsernames.remove(item.getUsername());
            return Mono.error(new IllegalArgumentException("Email '" + item.getEmail() + "' already exists"));
        }

        return fusionAuthUserService.registerUser(
                        item.getUsername(),
                        item.getEmail(),
                        item.getPassword(),
                        true,
                        List.of("USER"))
                .flatMap(profile -> userStubSyncHelper.upsertStub(
                                profile.getId(),
                                item.getUsername(),
                                item.getEmail(),
                                true,
                                true,
                                false)
                        .flatMap(savedUser -> userStubSyncHelper.ensureRoles(
                                        savedUser.getId(),
                                        profile.getRoles(),
                                        roleSyncHelper))
                        .onErrorResume(dbErr -> compensateFusionAuthCreate(profile.getId(), dbErr)));
    }

    private Mono<Void> compensateFusionAuthCreate(String fusionAuthUserId, Throwable dbErr) {
        return userRepository.findByFusionAuthUserId(fusionAuthUserId)
                .flatMap(existing -> Mono.<Void>error(dbErr))
                .switchIfEmpty(Mono.defer(() -> fusionAuthUserService.deleteUser(fusionAuthUserId, true)
                        .onErrorResume(cleanupErr -> {
                            log.warn("Compensating FusionAuth delete failed for id={}: {}",
                                    SanitizeUtil.forLog(fusionAuthUserId),
                                    SanitizeUtil.forLog(cleanupErr.getMessage()));
                            return Mono.empty();
                        })
                        .then(Mono.error(dbErr))));
    }

    private Mono<Void> recordError(String jobId, int index, BulkRegisterItem item, Throwable error) {
        String field = "unknown";
        String message = error.getMessage();

        if (error instanceof CustomException ce) {
            AuthResponseCode code = ce.getAuthResponseCode();
            if (code == AuthResponseCode.AUTH_000109_USER_IS_REGISTERED) {
                field = "username";
                message = "Username '" + item.getUsername() + "' already exists";
            } else if (code == AuthResponseCode.AUTH_000107_EMAIL_REGISTERED_BEFORE) {
                field = "email";
                message = "Email '" + item.getEmail() + "' already exists";
            } else if (code == AuthResponseCode.AUTH_000102_PASSWORD_POLICY_VIOLATION) {
                field = "password";
                message = "Password policy is not satisfied";
            } else if (message == null) {
                message = code.getCode();
            }
        }

        if (message == null) {
            message = "Processing error";
        }

        if ("unknown".equals(field)) {
            if (message.toLowerCase().contains("username")) {
                field = "username";
            } else if (message.toLowerCase().contains("email")) {
                field = "email";
            } else if (message.toLowerCase().contains("password")) {
                field = "password";
            }
        }

        BulkJobErrorEntity errorEntity = BulkJobErrorEntity.builder()
                .jobId(jobId)
                .recordIndex(index)
                .clientRefId(item.getClientRefId())
                .field(field)
                .message(message)
                .build();

        return bulkJobErrorRepository.save(errorEntity).then();
    }
}
