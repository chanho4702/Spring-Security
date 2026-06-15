package com.study.springsecurity.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record SignupRequest(
        @NotBlank String username,
        @NotBlank @Size(min = 4, message = "비밀번호는 4자 이상") String password
) {
}
