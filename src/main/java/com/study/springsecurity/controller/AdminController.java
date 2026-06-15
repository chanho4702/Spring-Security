package com.study.springsecurity.controller;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * ★5단계 새 학습 포인트: Method Security (@PreAuthorize).
 *
 * 이 메서드는 "인증됐을 뿐 아니라 ROLE_ADMIN 권한까지 있어야" 실행된다.
 *   - alice(ROLE_USER) 가 호출 → 인증은 OK 지만 권한 부족 → AccessDeniedException
 *                                → RestAccessDeniedHandler 가 403 Forbidden 으로 응답
 *   - admin(ROLE_ADMIN) 가 호출 → 통과 → 200 OK
 *
 * 포인트: 권한 검사를 URL 규칙(SecurityConfig)이 아니라 '메서드 위 애너테이션'으로 선언했다.
 *         서비스 계층 어디서든 같은 방식으로 잘게 권한을 걸 수 있다는 게 Method Security 의 힘이다.
 *
 * (hasRole('ADMIN') 은 자동으로 "ROLE_" 접두사를 붙여 ROLE_ADMIN 권한과 비교한다.)
 */
@RestController
@RequestMapping("/api/admin")
public class AdminController {

    @GetMapping
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> adminOnly(Authentication authentication) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("message", "🔐 관리자 전용 리소스 접근 성공! (ROLE_ADMIN 확인됨)");
        body.put("username", authentication.getName());
        body.put("authorities", authentication.getAuthorities().toString());
        return body;
    }
}
