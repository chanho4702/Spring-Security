package com.study.springsecurity.controller;

import com.study.springsecurity.store.RefreshTokenException;
import com.study.springsecurity.web.RefreshCookieFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 컨트롤러 단계에서 나는 예외를 일관된 JSON 으로 변환.
 *
 * ★5단계 분담 정리:
 *   - 필터 단계의 인증 실패(토큰 검증/누락) → RestAuthenticationEntryPoint(401), RestAccessDeniedHandler(403)
 *   - 컨트롤러 단계의 실패는 여기서 처리:
 *       · AuthenticationException  : 로그인 시 AuthenticationManager 가 던지는 인증 실패 → 401
 *       · RefreshTokenException    : /refresh, /logout 의 RT 처리 실패 → 401 + 쿠키 삭제
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    private final RefreshCookieFactory cookieFactory;

    public GlobalExceptionHandler(RefreshCookieFactory cookieFactory) {
        this.cookieFactory = cookieFactory;
    }

    /** 로그인 실패: 아이디 없음/비밀번호 불일치 등 (AuthenticationManager.authenticate 가 던짐). */
    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<Map<String, Object>> handleAuth(AuthenticationException e) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", "UNAUTHORIZED");
        body.put("code", "BAD_CREDENTIALS");
        body.put("message", "아이디 또는 비밀번호가 올바르지 않습니다");
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(body);
    }

    /**
     * Refresh Token 실패: INVALID / REUSE_DETECTED / REVOKED.
     * 더는 못 쓰는 RT이므로, 응답에 'Max-Age=0' Set-Cookie 를 실어 브라우저 쿠키도 함께 비운다.
     */
    @ExceptionHandler(RefreshTokenException.class)
    public ResponseEntity<Map<String, Object>> handleRefresh(RefreshTokenException e) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", "UNAUTHORIZED");
        body.put("code", e.getReason().name());
        body.put("message", e.getMessage());
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .header(HttpHeaders.SET_COOKIE, cookieFactory.clear().toString())
                .body(body);
    }
}
