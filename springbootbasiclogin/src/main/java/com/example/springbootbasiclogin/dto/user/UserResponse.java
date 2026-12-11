package com.example.springbootbasiclogin.dto.user;

import com.example.springbootbasiclogin.dto.fusionauth.FusionAuthUserProfile;
import com.example.springbootbasiclogin.entity.Users;
import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.ZonedDateTime;

@Data
@AllArgsConstructor
@NoArgsConstructor
@Builder
@JsonInclude(JsonInclude.Include.NON_NULL)
public class UserResponse {

    private int id;
    private String username;
    private String firstName;
    private String lastName;
    private String email;
    private String about;
    private String jobTitle;
    private String languages;
    private String skills;
    private String projectsAndExperiences;
    private String assignments;
    private String profilePic;
    private boolean active;
    private boolean verified;
    private ZonedDateTime createdAt;
    private ZonedDateTime updatedAt;

    public static UserResponse from(Users user) {
        return from(user, null);
    }

    public static UserResponse from(Users user, FusionAuthUserProfile ciamProfile) {
        if (user == null) {
            return null;
        }
        return UserResponse.builder()
                .id(user.getId())
                .username(user.getUsername() != null ? user.getUsername() : (ciamProfile != null ? ciamProfile.getUsername() : null))
                .email(user.getEmail() != null ? user.getEmail() : (ciamProfile != null ? ciamProfile.getEmail() : null))
                .firstName(ciamProfile != null ? ciamProfile.getFirstName() : null)
                .lastName(ciamProfile != null ? ciamProfile.getLastName() : null)
                .about(ciamProfile != null ? ciamProfile.getAbout() : null)
                .jobTitle(ciamProfile != null ? ciamProfile.getJobTitle() : null)
                .languages(ciamProfile != null ? ciamProfile.getLanguages() : null)
                .skills(ciamProfile != null ? ciamProfile.getSkills() : null)
                .projectsAndExperiences(ciamProfile != null ? ciamProfile.getProjectsAndExperiences() : null)
                .assignments(ciamProfile != null ? ciamProfile.getAssignments() : null)
                .profilePic(ciamProfile != null ? ciamProfile.getProfilePic() : null)
                .active(user.isActive())
                .verified(user.isVerified())
                .createdAt(user.getCreatedAt())
                .updatedAt(user.getUpdatedAt())
                .build();
    }
}
