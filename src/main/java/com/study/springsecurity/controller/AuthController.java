package com.study.springsecurity.controller;

import com.study.springsecurity.config.TokenProperties;
import com.study.springsecurity.domain.User;
import com.study.springsecurity.dto.LoginRequest;
import com.study.springsecurity.dto.SignupRequest;
import com.study.springsecurity.dto.TokenResponse;
import com.study.springsecurity.jwt.JwtException;
import com.study.springsecurity.jwt.JwtProvider;
import com.study.springsecurity.store.AccessTokenBlacklist;
import com.study.springsecurity.store.RefreshTokenException;
import com.study.springsecurity.store.RefreshTokenStore;
import com.study.springsecurity.store.UserStore;
import com.study.springsecurity.web.RefreshCookieFactory;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 인증 API — 5단계 Spring Security.
 *
 * ★4단계와의 가장 큰 차이는 login() 안에 있다:
 *   - 4단계: userStore.findByUsername(...).filter(matches...) 로 비밀번호를 '직접' 대조했다.
 *   - 5단계: AuthenticationManager.authenticate(...) 한 줄에 위임한다.
 *            → 내부적으로 CustomUserDetailsService 로 사용자를 불러오고,
 *              DaoAuthenticationProvider 가 PasswordEncoder 로 비번을 대조한다.
 *            → 실패하면 AuthenticationException 이 나고 GlobalExceptionHandler 가 401 로 변환.
 *
 * 토큰 발급/회전/무효화(refresh/logout/demo)의 메커니즘은 4단계 그대로다.
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthenticationManager authenticationManager;
    private final UserStore userStore;
    private final JwtProvider jwtProvider;
    private final RefreshTokenStore refreshStore;
    private final AccessTokenBlacklist blacklist;
    private final RefreshCookieFactory cookieFactory;
    private final TokenProperties props;

    public AuthController(AuthenticationManager authenticationManager, UserStore userStore,
                          JwtProvider jwtProvider, RefreshTokenStore refreshStore,
                          AccessTokenBlacklist blacklist, RefreshCookieFactory cookieFactory,
                          TokenProperties props) {
        this.authenticationManager = authenticationManager;
        this.userStore = userStore;
        this.jwtProvider = jwtProvider;
        this.refreshStore = refreshStore;
        this.blacklist = blacklist;
        this.cookieFactory = cookieFactory;
        this.props = props;
    }

    /** 회원가입 — 가입은 ROLE_USER 로 고정. */
    @PostMapping("/signup")
    public ResponseEntity<Map<String, String>> signup(@Valid @RequestBody SignupRequest request) {
        try {
            User user = userStore.save(request.username(), request.password(), "USER");
            return ResponseEntity.status(HttpStatus.CREATED)
                    .body(Map.of("username", user.username(), "message", "회원가입 완료"));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, e.getMessage());
        }
    }

    /**
     * 로그인 → AuthenticationManager 로 인증 후 AT(본문) + RT(HttpOnly 쿠키) 발급.
     * 비밀번호 검증을 직접 하지 않는 게 5단계의 핵심.
     */
    @PostMapping("/login")
    public ResponseEntity<TokenResponse> login(@Valid @RequestBody LoginRequest request) {
        // ★ 인증 위임 — 실패하면 AuthenticationException 이 던져진다(→ 401).
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.username(), request.password()));

        String username = authentication.getName();
        String role = extractRole(authentication);   // "ROLE_USER" → "USER"

        String accessToken = issueAccessToken(username, role);
        RefreshTokenStore.Issued rt = refreshStore.issue(username);

        return withRefreshCookie(cookieFactory.create(rt.tokenId()),
                tokenResponse(accessToken, rt.fingerprint()));
    }

    /**
     * 토큰 갱신 — '회전'. (4단계 그대로)
     * 쿠키의 RT를 검증·회전시켜 새 AT + 새 RT를 내려준다. 옛 RT는 그 순간 폐기된다.
     */
    @PostMapping("/refresh")
    public ResponseEntity<TokenResponse> refresh(HttpServletRequest httpRequest) {
        String presented = readRefreshCookie(httpRequest);
        if (presented == null) {
            throw new RefreshTokenException(RefreshTokenException.Reason.INVALID,
                    "Refresh Token 쿠키가 없습니다 — 먼저 로그인하세요");
        }
        RefreshTokenStore.Issued rotated = refreshStore.rotate(presented);

        // 새 AT 발급 — 역할(role)은 사용자 저장소에서 다시 읽어 담는다.
        String role = userStore.findByUsername(rotated.username()).map(User::role).orElse("USER");
        String accessToken = issueAccessToken(rotated.username(), role);

        return withRefreshCookie(cookieFactory.create(rotated.tokenId()),
                tokenResponse(accessToken, rotated.fingerprint()));
    }

    /**
     * 로그아웃 — 두 토큰을 모두 '진짜로' 죽인다. (4단계 그대로)
     *   1) RT 패밀리 무효화 (Redis 포인터 제거)
     *   2) 현재 AT의 jti를 블랙리스트에 등록 (만료 전이라도 즉시 거절되게)
     *   3) 쿠키 삭제 (Max-Age=0)
     */
    @PostMapping("/logout")
    public ResponseEntity<Map<String, Object>> logout(
            HttpServletRequest httpRequest,
            @RequestHeader(name = "Authorization", required = false) String authorization) {

        String presented = readRefreshCookie(httpRequest);
        if (presented != null) {
            refreshStore.revokeByToken(presented);   // 1) RT 무효화
        }
        boolean atRevoked = blacklistAccessToken(authorization); // 2) AT 블랙리스트

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("message", "로그아웃 완료");
        body.put("refreshTokenRevoked", presented != null);
        body.put("accessTokenBlacklisted", atRevoked);
        return withRefreshCookie(cookieFactory.clear(), body); // 3) 쿠키 삭제
    }

    /** 학습용 시뮬레이션: 재사용 탐지를 서버가 혼자 끝까지 보여준다. (4단계 그대로) */
    @PostMapping("/demo/reuse")
    public List<Map<String, Object>> demoReuse() {
        List<Map<String, Object>> steps = new ArrayList<>();

        RefreshTokenStore.Issued a = refreshStore.issue("demo-victim");
        steps.add(step("① 로그인", true, "RT 'A' 발급 → 이게 지금 유효한 토큰", a.fingerprint()));

        RefreshTokenStore.Issued b = refreshStore.rotate(a.tokenId());
        steps.add(step("② 정상 갱신(회전)", true,
                "A로 갱신 → 'B' 발급. 이제 A는 폐기, B만 유효", a.fingerprint() + " → " + b.fingerprint()));

        try {
            refreshStore.rotate(a.tokenId());
            steps.add(step("③ 공격자: 가로챈 옛 RT 'A' 재사용", false, "통과되면 안 되는데...?", a.fingerprint()));
        } catch (RefreshTokenException e) {
            steps.add(step("③ 공격자: 가로챈 옛 RT 'A' 재사용", false,
                    "🚨 " + e.getReason() + " — " + e.getMessage(), a.fingerprint()));
        }

        try {
            refreshStore.rotate(b.tokenId());
            steps.add(step("④ 피해자: 최신 RT 'B'로 갱신", false, "성공?! (이러면 탈취 못 막음)", b.fingerprint()));
        } catch (RefreshTokenException e) {
            steps.add(step("④ 피해자: 최신 RT 'B'로 갱신", false,
                    "함께 막힘 → 강제 로그아웃(" + e.getReason() + "). 안전을 위한 의도된 동작", b.fingerprint()));
        }
        return steps;
    }

    // ─────────────────────────── 내부 헬퍼 ───────────────────────────

    /** Authentication 의 권한("ROLE_USER")에서 JWT role 클레임용 값("USER")을 뽑는다. */
    private String extractRole(Authentication authentication) {
        return authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .findFirst()
                .map(a -> a.startsWith("ROLE_") ? a.substring("ROLE_".length()) : a)
                .orElse("USER");
    }

    private String issueAccessToken(String username, String role) {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("role", role);
        return jwtProvider.issue(username, claims);
    }

    private TokenResponse tokenResponse(String accessToken, String rtFingerprint) {
        return new TokenResponse("Bearer", accessToken,
                props.accessTokenValiditySeconds(), props.refreshTokenValiditySeconds(), rtFingerprint);
    }

    private <T> ResponseEntity<T> withRefreshCookie(ResponseCookie cookie, T body) {
        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cookie.toString())
                .body(body);
    }

    /** 요청 쿠키들 중 RT 쿠키 값을 꺼낸다(없으면 null). */
    private String readRefreshCookie(HttpServletRequest request) {
        if (request.getCookies() == null) return null;
        for (Cookie c : request.getCookies()) {
            if (c.getName().equals(cookieFactory.cookieName())) {
                return c.getValue();
            }
        }
        return null;
    }

    /** Authorization 헤더의 AT가 (서명 OK + 미만료)면 jti를 남은 수명만큼 블랙리스트에 올린다. */
    private boolean blacklistAccessToken(String authorization) {
        if (authorization == null || !authorization.startsWith("Bearer ")) return false;
        String token = authorization.substring("Bearer ".length()).trim();
        try {
            Map<String, Object> claims = jwtProvider.verify(token);
            String jti = (String) claims.get("jti");
            long exp = ((Number) claims.get("exp")).longValue();
            long ttl = exp - Instant.now().getEpochSecond();
            blacklist.revoke(jti, ttl);
            return ttl > 0;
        } catch (JwtException e) {
            return false; // 이미 만료/위조면 블랙리스트할 필요 없음
        }
    }

    private Map<String, Object> step(String title, boolean ok, String detail, String rt) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("title", title);
        m.put("ok", ok);
        m.put("detail", detail);
        m.put("rt", rt);
        return m;
    }
}
