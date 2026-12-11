package com.example.springbootbasiclogin.dto.auth;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.ToString;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class ResetPasswordRequest {

    @ToString.Exclude
    @NotBlank
    private String verificationToken;

    @ToString.Exclude
    @NotBlank
    private String password;
}
