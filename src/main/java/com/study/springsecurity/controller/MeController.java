package com.study.springsecurity.controller;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 보호된 리소스. 토큰이 유효해야만 도달한다.
 *
 * ★4단계와의 차이: 신원 정보를 꺼내는 출처가 바뀌었다.
 *   - 4단계: request.getAttribute("claims") (인터셉터가 넣어준 값)
 *   - 5단계: 메서드 파라미터로 Authentication 을 받는다 (JwtAuthenticationFilter 가 SecurityContext에 넣어둠).
 *            Spring Security 가 현재 인증 주체를 자동으로 주입해 준다.
 *
 * 여기 도달했다는 것 자체가 "인증을 통과했다"는 증거다(SecurityFilterChain의 authenticated() 규칙).
 */
@RestController
@RequestMapping("/api/me")
public class MeController {

    @GetMapping
    public Map<String, Object> me(Authentication authentication) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("message", "보호된 리소스 접근 성공! 토큰이 유효합니다.");
        body.put("username", authentication.getName());
        body.put("authorities", authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority).toList());

        // 필터가 details 에 실어둔 JWT 클레임 전체(jti, exp 등)를 그대로 보여준다.
        if (authentication.getDetails() instanceof Map<?, ?> claims) {
            body.put("claims", claims);
            body.put("role", claims.get("role"));
        }
        return body;
    }
}
