package com.study.springsecurity.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * ★5단계 새 개념: 401 과 403 의 구분.
 *
 *   - 401 Unauthorized : "너 누군지 모르겠다" (인증 자체 실패) → AuthenticationEntryPoint
 *   - 403 Forbidden    : "누군진 알겠는데, 권한이 없다" → AccessDeniedHandler  ← 여기
 *
 * 예: ROLE_USER 인 alice 가 @PreAuthorize("hasRole('ADMIN')") 가 걸린 /api/admin 을 호출하면,
 *     인증은 됐지만(누군지는 안다) 권한이 모자라서 AccessDeniedException 이 나고, 이 핸들러가 403 JSON 을 돌려준다.
 */
@Component
public class RestAccessDeniedHandler implements AccessDeniedHandler {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response,
                       AccessDeniedException accessDeniedException) throws IOException {

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", "FORBIDDEN");
        body.put("code", "ACCESS_DENIED");
        body.put("message", "권한이 없습니다 — 이 리소스는 더 높은 권한(role)이 필요합니다");

        response.setStatus(HttpServletResponse.SC_FORBIDDEN); // 403
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        objectMapper.writeValue(response.getWriter(), body);
    }
}
