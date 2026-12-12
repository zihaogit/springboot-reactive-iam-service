package com.example.springbootbasiclogin.service.user;

import com.example.springbootbasiclogin.dto.user.ChangePasswordRequest;
import com.example.springbootbasiclogin.dto.user.UserProfileUpdateRequest;
import com.example.springbootbasiclogin.dto.user.UserResponse;
import com.example.springbootbasiclogin.entity.Users;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.security.Principal;

public interface UserService {

    /* Managing User Profile */
    Flux<UserResponse> findAll();

    Flux<UserResponse> findAll(int page, int size);

    Flux<UserResponse> findAll(String query, int page, int size);

    Flux<UserResponse> findAllAfterCursor(int afterId, int size);

    Mono<Users> findById(int theId);

    Mono<UserResponse> findByIdAuthorized(int theId, Principal principal);

    Mono<UserResponse> getCurrentUser(Principal principal);

    Mono<UserResponse> updateProfile(int id, UserProfileUpdateRequest request, Principal principal);

    Mono<UserResponse> updateCurrentUser(UserProfileUpdateRequest request, Principal principal);

    Mono<String> changePassword(int id, ChangePasswordRequest request, Principal principal);

    Mono<String> changeCurrentPassword(ChangePasswordRequest request, Principal principal);

    Mono<String> deleteById(int theId);
}