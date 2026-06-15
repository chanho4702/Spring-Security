package com.study.springsecurity.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * ★5단계: "인증 안 된 요청이 보호 리소스에 닿았다"를 401 JSON 으로 변환하는 곳.
 *
 * 4단계에서는 GlobalExceptionHandler 가 JwtException → 401 로 바꿨다.
 * 5단계에서는 인증 실패가 '필터 단계'에서 일어나므로(컨트롤러 진입 전),
 * Spring Security 의 AuthenticationEntryPoint 가 그 역할을 맡는다.
 *
 * 두 가지 경로로 호출된다:
 *   ① JwtAuthenticationFilter 가 토큰 검증 실패 시 직접 commence() 호출
 *      → request 속성에 담아둔 구체 코드(EXPIRED 등)를 그대로 내려준다.
 *   ② 토큰이 아예 없이 보호 경로에 접근 → Security가 호출
 *      → 일반적인 "인증 필요(REQUIRED)" 메시지를 내려준다.
 */
@Component
public class RestAuthenticationEntryPoint implements AuthenticationEntryPoint {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException authException) throws IOException {

        Object code = request.getAttribute(JwtAuthenticationFilter.ERROR_CODE_ATTR);
        Object message = request.getAttribute(JwtAuthenticationFilter.ERROR_MESSAGE_ATTR);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", "UNAUTHORIZED");
        body.put("code", code != null ? code : "REQUIRED");
        body.put("message", message != null ? message
                : "인증이 필요합니다 — 유효한 Access Token을 Authorization 헤더로 제시하세요");

        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED); // 401
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        objectMapper.writeValue(response.getWriter(), body);
    }
}
