package com.example.springbootbasiclogin.dto.auth;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.ToString;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class RefreshTokenRequest {

    @ToString.Exclude
    @NotBlank(message = "Refresh token cannot be blank")
    private String refreshToken;
}
