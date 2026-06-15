package com.study.springsecurity.security;

import com.study.springsecurity.jwt.JwtException;
import com.study.springsecurity.jwt.JwtProvider;
import com.study.springsecurity.store.AccessTokenBlacklist;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.Map;

/**
 * ★5단계의 심장: 4단계의 BearerAuthInterceptor 를 Spring Security 필터로 이관한 것.
 *
 * 무엇이 바뀌었나(역할은 같다, '서식'이 바뀐다):
 *   - HandlerInterceptor.preHandle(...)  → OncePerRequestFilter.doFilterInternal(...)
 *   - 통과 시 request.setAttribute("claims", ...) → SecurityContextHolder 에 Authentication 저장
 *   - 실패 시 예외를 던져 GlobalExceptionHandler가 처리  → AuthenticationEntryPoint 로 직접 401 응답
 *   - "어디에 걸지"를 직접 정하던 것(WebConfig)  → SecurityFilterChain 의 addFilterBefore 한 줄
 *
 * 동작:
 *   1) Authorization 헤더가 없으면 → 그냥 통과(인증 안 한 채로 다음 필터로).
 *      보호 경로면 뒤에서 Security가 "인증 필요(401)"로 막는다. (직접 MALFORMED 던지지 않음)
 *   2) "Bearer <AT>" 가 있으면 → 서명·만료 검증 + 블랙리스트 대조.
 *      통과하면 권한(ROLE_*)을 담은 Authentication 을 만들어 SecurityContext 에 넣는다.
 *      → 이 순간부터 이 요청은 '인증된 사용자'로 취급되고, @PreAuthorize/authorizeHttpRequests가 동작한다.
 *   3) 토큰이 있는데 검증 실패(JwtException)면 → 401 JSON 으로 즉시 응답하고 체인을 끊는다.
 */
@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    /** 검증 실패 코드/메시지를 EntryPoint 에 전달하는 request 속성 키. */
    public static final String ERROR_CODE_ATTR = "jwtErrorCode";
    public static final String ERROR_MESSAGE_ATTR = "jwtErrorMessage";

    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtProvider jwtProvider;
    private final AccessTokenBlacklist blacklist;
    private final AuthenticationEntryPoint entryPoint;

    public JwtAuthenticationFilter(JwtProvider jwtProvider, AccessTokenBlacklist blacklist,
                                   AuthenticationEntryPoint entryPoint) {
        this.jwtProvider = jwtProvider;
        this.blacklist = blacklist;
        this.entryPoint = entryPoint;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        String header = request.getHeader("Authorization");

        // 1) 토큰이 아예 없으면 인증 시도하지 않고 통과. (보호 경로 차단은 Security에 맡긴다)
        if (header == null || !header.startsWith(BEARER_PREFIX)) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = header.substring(BEARER_PREFIX.length()).trim();
        try {
            // 2-a) 서명·만료 검증 (3·4단계의 JwtProvider 그대로 사용)
            Map<String, Object> claims = jwtProvider.verify(token);

            // 2-b) ★ 블랙리스트 대조 — 서명·만료가 멀쩡해도 무효화(로그아웃)된 토큰이면 거절
            String jti = (String) claims.get("jti");
            if (blacklist.isRevoked(jti)) {
                throw new JwtException(JwtException.Code.REVOKED,
                        "무효화된 토큰입니다 (로그아웃됨) — 다시 로그인하세요");
            }

            // 2-c) 검증 통과 → Authentication 생성해 SecurityContext에 저장.
            //   principal = 사용자명, authorities = [ROLE_<role>].
            //   claims 전체는 details 에 실어, 컨트롤러(/api/me)에서 꺼내 보여줄 수 있게 한다.
            String username = (String) claims.get("sub");
            String role = (String) claims.getOrDefault("role", "USER");
            var authorities = List.of(new SimpleGrantedAuthority("ROLE_" + role));

            AbstractAuthenticationToken authentication =
                    new UsernamePasswordAuthenticationToken(username, null, authorities);
            authentication.setDetails(claims);
            SecurityContextHolder.getContext().setAuthentication(authentication);

            filterChain.doFilter(request, response);

        } catch (JwtException e) {
            // 3) 토큰이 있는데 검증 실패 → 체인을 끊고 401 JSON 으로 응답.
            //   구체적 코드(EXPIRED/BAD_SIGNATURE/REVOKED/MALFORMED)를 EntryPoint에 넘겨 화면이 원인을 구분하게 한다.
            SecurityContextHolder.clearContext();
            request.setAttribute(ERROR_CODE_ATTR, e.getCode().name());
            request.setAttribute(ERROR_MESSAGE_ATTR, e.getMessage());
            entryPoint.commence(request, response,
                    new org.springframework.security.authentication.BadCredentialsException(e.getMessage(), e));
        }
    }
}
