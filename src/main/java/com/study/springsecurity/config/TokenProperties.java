package com.study.springsecurity.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * application.yml 의 token.* 설정을 담는 객체. (4단계 그대로)
 *
 * 토큰 수명 비교:
 *   - accessTokenValiditySeconds  : 짧다. 자체검증(stateless) 토큰이라 한번 발급하면 못 막으니, 수명을 짧게 둔다.
 *   - refreshTokenValiditySeconds : 길다. 대신 서버(Redis)가 '기억'하므로 언제든 무효화할 수 있다.
 *
 * @param secret                      HMAC-SHA256 서명 키 (서버만 아는 비밀)
 * @param issuer                      발급자 식별자 (payload 의 iss 클레임)
 * @param accessTokenValiditySeconds  액세스 토큰 유효시간(초)
 * @param refreshTokenValiditySeconds 리프레시 토큰 유효시간(초)
 * @param cookie                      Refresh Token을 실어 보내는 쿠키 설정
 */
@ConfigurationProperties(prefix = "token")
public record TokenProperties(
        String secret,
        String issuer,
        long accessTokenValiditySeconds,
        long refreshTokenValiditySeconds,
        Cookie cookie
) {
    /**
     * Refresh Token 쿠키 설정.
     *
     * @param name     쿠키 이름
     * @param httpOnly true면 JS(document.cookie)가 못 읽는다 → XSS 방어의 핵심
     * @param secure   true면 https에서만 전송 (운영 필수, localhost 실습은 false)
     * @param sameSite Strict/Lax/None — 크로스사이트 전송 정책(CSRF 방어)
     * @param path     이 경로 이하 요청에만 쿠키가 실린다 (노출 최소화)
     */
    public record Cookie(
            String name,
            boolean httpOnly,
            boolean secure,
            String sameSite,
            String path
    ) {
    }
}
