package com.study.springsecurity.config;

import com.study.springsecurity.security.JwtAuthenticationFilter;
import com.study.springsecurity.security.RestAccessDeniedHandler;
import com.study.springsecurity.security.RestAuthenticationEntryPoint;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * ★5단계의 설계도: 4단계의 WebConfig(인터셉터 등록)를 Spring Security 의 SecurityFilterChain 으로 이관.
 *
 * 한눈에 보는 이관:
 *   - WebConfig.addInterceptors(...)  →  SecurityFilterChain (필터 체인 구성)
 *   - 인터셉터가 걸리는 경로 지정       →  authorizeHttpRequests (경로별 인가 규칙)
 *   - BearerAuthInterceptor           →  addFilterBefore(JwtAuthenticationFilter, ...)
 *   - @EnableMethodSecurity           →  @PreAuthorize 같은 메서드 단위 보안 활성화(컨트롤러에서 사용)
 *
 * 핵심 설정 의도:
 *   - STATELESS : 서버는 세션을 만들지 않는다(JWT가 매 요청 신원을 증명). 4단계 철학 그대로.
 *   - csrf 비활성 : 세션/폼이 아니라 Bearer 토큰 + SameSite 쿠키 기반이므로 CSRF 토큰이 불필요.
 *   - 폼로그인/HTTP Basic 비활성 : 우리는 /api/auth/login(JSON) 으로 직접 로그인한다.
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity   // ★ @PreAuthorize("hasRole('ADMIN')") 등 메서드 보안을 켠다 (AdminController에서 사용)
public class SecurityConfig {

    /**
     * 비밀번호 인코더. 4단계엔 UserStore가 직접 new 했지만, 5단계엔 @Bean 으로 올려
     * DaoAuthenticationProvider(로그인 검증)와 UserStore(가입 시 해싱)가 '같은 인코더'를 공유한다.
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    /**
     * 로그인에 쓰는 AuthenticationManager.
     * UserDetailsService(CustomUserDetailsService) + PasswordEncoder 빈이 있으면
     * 스프링이 DaoAuthenticationProvider 를 자동 구성하고, 이 매니저가 그걸 사용한다.
     * AuthController.login() 이 이 빈을 주입받아 authenticate() 를 호출한다.
     */
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }

    @Bean
    public SecurityFilterChain filterChain(
            HttpSecurity http,
            JwtAuthenticationFilter jwtAuthenticationFilter,
            RestAuthenticationEntryPoint authenticationEntryPoint,
            RestAccessDeniedHandler accessDeniedHandler) throws Exception {

        http
                // REST + JWT 라서 CSRF 토큰 메커니즘은 끈다. (RT 쿠키는 SameSite=Strict 로 1차 방어)
                .csrf(csrf -> csrf.disable())
                // 세션을 만들지 않는다 — 매 요청을 토큰으로만 인증한다(stateless).
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                // 우리는 JSON API(/api/auth/login)로 로그인하므로 기본 폼로그인/Basic 인증은 끈다.
                .formLogin(form -> form.disable())
                .httpBasic(basic -> basic.disable())
                .logout(logout -> logout.disable())   // 로그아웃도 /api/auth/logout 에서 직접 처리

                // 경로별 인가 규칙 (4단계 WebConfig의 "어디에 인터셉터를 걸까"의 후신)
                .authorizeHttpRequests(auth -> auth
                        // 화면/정적 리소스/인증 API 는 누구나 접근 가능
                        .requestMatchers("/", "/index.html", "/style.css", "/app.js",
                                "/favicon.ico", "/error").permitAll()
                        .requestMatchers("/api/auth/**").permitAll()
                        // 그 외 모든 요청(/api/me, /api/admin ...)은 인증 필요.
                        //  ※ /api/admin 의 'ADMIN 권한' 요구는 일부러 URL이 아니라
                        //    @PreAuthorize(메서드 보안)로 건다 → Method Security 를 눈으로 보려고.
                        .anyRequest().authenticated())

                // ★ 우리 JWT 필터를 표준 로그인 필터 앞에 끼운다.
                //   → 요청이 들어오면 가장 먼저 Bearer 토큰을 보고 SecurityContext 를 채운다.
                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class)

                // 401(인증 실패)과 403(권한 부족)을 각각 JSON 으로 응답.
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler));

        return http.build();
    }
}
