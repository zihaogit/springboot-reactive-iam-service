package com.example.springbootbasiclogin.dto.auth;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.ToString;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class RegisterRequest {

    @NotBlank
    @Size(max = 255)
    private String username;

    @ToString.Exclude
    @NotBlank
    private String password;

    @NotBlank
    @Email
    @Size(max = 255)
    @Schema(description = "Email that wants to be registered", example = "user@example.com")
    private String email;
}
