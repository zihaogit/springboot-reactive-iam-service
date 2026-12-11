package com.example.springbootbasiclogin.dto.fusionauth;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

/**
 * Canonical CIAM user profile retrieved from FusionAuth (and cached short-term in Redis).
 * Extended profile details and credentials live in FusionAuth rather than PostgreSQL.
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonIgnoreProperties(ignoreUnknown = true)
public class FusionAuthUserProfile {

    private String id;
    private String username;
    private String email;
    private String firstName;
    private String lastName;
    private String about;
    private String jobTitle;
    private String languages;
    private String skills;
    private String projectsAndExperiences;
    private String assignments;
    private String profilePic;
    private boolean active;
    private boolean verified;
    private Long lastUpdateInstant;
    private List<String> roles;
}
