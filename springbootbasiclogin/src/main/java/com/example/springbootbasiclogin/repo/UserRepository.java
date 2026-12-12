package com.example.springbootbasiclogin.repo;

import com.example.springbootbasiclogin.entity.Users;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import org.springframework.stereotype.Repository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.ZonedDateTime;
import java.util.Collection;

@Repository
public interface UserRepository extends ReactiveCrudRepository<Users, Integer> {

    Mono<Users> findByUsername(String username);

    Mono<Users> findByEmail(String email);

    Mono<Users> findByFusionAuthUserId(String fusionAuthUserId);

    Flux<Users> findAllByFusionAuthUserIdIn(Collection<String> fusionAuthUserIds);

    Flux<Users> findAllByUsernameIn(Collection<String> usernames);

    Flux<Users> findAllByEmailIn(Collection<String> emails);

    @Query("SELECT username FROM users WHERE id = :id")
    Mono<String> findUsernameById(int id);

    @Query("SELECT * FROM users WHERE username = :username AND verified = true")
    Mono<Users> findByUsernameAndStatus(String username);

    @Query("SELECT * FROM users u WHERE u.verified = false AND (u.created_at IS NOT NULL AND u.created_at < :cutoffTime)")
    Flux<Users> findAbandonedUnverifiedUsers(ZonedDateTime cutoffTime);

    @Query("SELECT * FROM users ORDER BY id LIMIT :limit OFFSET :offset")
    Flux<Users> findAllPaginated(int limit, long offset);

    /**
     * Keyset (cursor) pagination avoiding O(N) OFFSET scans on deep pages.
     */
    @Query("SELECT * FROM users WHERE id > :afterId ORDER BY id ASC LIMIT :limit")
    Flux<Users> findAllAfterCursor(int afterId, int limit);

    @Query("SELECT * FROM users WHERE fusionauth_user_id IS NOT NULL AND active = true ORDER BY id ASC LIMIT :limit OFFSET :offset")
    Flux<Users> findActiveLinkedUsers(int limit, long offset);
}
