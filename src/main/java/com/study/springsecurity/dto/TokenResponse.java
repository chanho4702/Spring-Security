package com.study.springsecurity.dto;

/**
 * 로그인/갱신 성공 시 내려주는 응답. (4단계 그대로)
 *
 * Access Token만 본문(JSON)으로 내려준다. Refresh Token은 본문에 없다!
 *   → RT는 Set-Cookie(HttpOnly)로 따로 나간다. 그래서 프론트 JS는 RT를 '값으로' 만질 수 없다.
 *   → 대신 회전이 일어났는지 눈으로 보라고, 토큰 자체가 아닌 '지문'만 함께 내려준다.
 *
 * @param tokenType               인증 헤더에 붙일 접두사. 항상 "Bearer".
 * @param accessToken             발급된 Access Token(JWT, a.b.c). 프론트는 JS 메모리에만 보관.
 * @param expiresIn               AT 만료까지 남은 시간(초) — 화면 카운트다운용
 * @param refreshExpiresIn        RT 만료까지 남은 시간(초) — 참고용
 * @param refreshTokenFingerprint RT의 '지문'(앞 8글자+길이). 토큰 본체가 아님 → 인증에 못 씀.
 */
public record TokenResponse(
        String tokenType,
        String accessToken,
        long expiresIn,
        long refreshExpiresIn,
        String refreshTokenFingerprint
) {
}
