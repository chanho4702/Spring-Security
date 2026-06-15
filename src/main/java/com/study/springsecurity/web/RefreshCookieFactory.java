package com.study.springsecurity.web;

import com.study.springsecurity.config.TokenProperties;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * Refresh Token을 담는 HttpOnly 쿠키를 만들고/지운다. (4단계 그대로)
 *
 * RT를 '응답 본문(JSON)'이 아니라 'Set-Cookie 헤더'로 내려보낸다.
 *   - HttpOnly  → JS(document.cookie)가 못 읽음 → XSS로 토큰 탈취 불가
 *   - SameSite  → 크로스사이트 요청에 안 실림 → CSRF 1차 방어
 *   - Path      → /api/auth 이하에만 자동 첨부 → /api/me 같은 일반 요청엔 노출조차 안 됨
 *   - Max-Age   → RT 유효시간과 맞춤
 *
 * 대비되는 짝: Access Token은 쿠키가 아니라 JSON 본문으로 내려준다(프론트는 JS 메모리에만 보관).
 */
@Component
public class RefreshCookieFactory {

    private final TokenProperties.Cookie cfg;
    private final Duration maxAge;

    public RefreshCookieFactory(TokenProperties props) {
        this.cfg = props.cookie();
        this.maxAge = Duration.ofSeconds(props.refreshTokenValiditySeconds());
    }

    /** RT 값을 담은 쿠키 — 로그인/회전 응답에 Set-Cookie 로 붙인다. */
    public ResponseCookie create(String refreshToken) {
        return base(refreshToken, maxAge).build();
    }

    /** 빈 값 + Max-Age=0 쿠키 — 로그아웃 시 브라우저가 쿠키를 즉시 지우게 한다. */
    public ResponseCookie clear() {
        return base("", Duration.ZERO).build();
    }

    private ResponseCookie.ResponseCookieBuilder base(String value, Duration age) {
        return ResponseCookie.from(cfg.name(), value)
                .httpOnly(cfg.httpOnly())
                .secure(cfg.secure())
                .sameSite(cfg.sameSite())
                .path(cfg.path())
                .maxAge(age);
    }

    public String cookieName() {
        return cfg.name();
    }
}
