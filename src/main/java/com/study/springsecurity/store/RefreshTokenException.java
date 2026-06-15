package com.study.springsecurity.store;

/**
 * Refresh Token 처리(검증/회전) 실패를 나타내는 예외. (4단계 그대로)
 * reason 으로 원인을 구분해, 화면이 "왜 거절됐는지"를 보여줄 수 있게 한다.
 */
public class RefreshTokenException extends RuntimeException {

    public enum Reason {
        INVALID,        // Redis에 없음 — 없는 토큰이거나 TTL 만료로 사라짐
        REUSE_DETECTED, // 이미 회전된(폐기된) 옛 RT가 다시 들어옴 → 탈취 의심 → 패밀리 전체 무효화
        REVOKED         // 패밀리가 이미 무효화됨 (로그아웃했거나 재사용 탐지로 폭파됨)
    }

    private final Reason reason;

    public RefreshTokenException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    public Reason getReason() {
        return reason;
    }
}
