package com.study.springsecurity;

import com.study.springsecurity.config.TokenProperties;
import com.study.springsecurity.jwt.JwtException;
import com.study.springsecurity.jwt.JwtProvider;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * JwtProvider 단위 테스트 — 스프링 컨텍스트 없이 바로 검증. (3·4단계 그대로)
 * JWT 발급/검증 알맹이는 5단계에서도 변하지 않았음을 이 테스트가 보증한다.
 */
class JwtProviderTest {

    /** 테스트용 TokenProperties 생성기 (쿠키 설정은 JwtProvider가 안 쓰므로 null). */
    private static TokenProperties props(long accessValidity) {
        return new TokenProperties(
                "test-secret-key-1234567890-abcdefghijklmnop", "test-iss",
                accessValidity, 600, null);
    }

    private final JwtProvider provider = new JwtProvider(props(60));

    @Test
    void 발급한_토큰은_검증을_통과하고_클레임을_담는다() {
        String token = provider.issue("alice", Map.of("role", "USER"));

        Map<String, Object> claims = provider.verify(token);

        assertEquals("alice", claims.get("sub"));
        assertEquals("USER", claims.get("role"));
        assertEquals("test-iss", claims.get("iss"));
        assertTrue(token.split("\\.").length == 3, "JWT는 3부분이어야 한다");
    }

    @Test
    void 발급한_토큰마다_고유한_jti가_담긴다() {
        // jti는 블랙리스트(무효화)의 키 → 토큰마다 달라야 한다.
        Map<String, Object> a = provider.verify(provider.issue("alice", Map.of()));
        Map<String, Object> b = provider.verify(provider.issue("alice", Map.of()));

        assertNotNull(a.get("jti"), "jti가 있어야 한다");
        assertNotEquals(a.get("jti"), b.get("jti"), "토큰마다 jti는 달라야 한다");
    }

    @Test
    void 페이로드를_위조하면_서명검증에_실패한다() {
        String token = provider.issue("alice", Map.of("role", "USER"));
        String[] parts = token.split("\\.");
        // 서명(parts[2])은 그대로 두고 페이로드만 바꿔치기
        String tampered = parts[0] + "." + parts[1] + "x." + parts[2];

        JwtException ex = assertThrows(JwtException.class, () -> provider.verify(tampered));
        assertEquals(JwtException.Code.BAD_SIGNATURE, ex.getCode());
    }

    @Test
    void 만료된_토큰은_EXPIRED로_거절된다() throws InterruptedException {
        JwtProvider shortLived = new JwtProvider(props(1));
        String token = shortLived.issue("alice", Map.of());

        Thread.sleep(1100); // 1초 만료 + 여유

        JwtException ex = assertThrows(JwtException.class, () -> shortLived.verify(token));
        assertEquals(JwtException.Code.EXPIRED, ex.getCode());
    }

    @Test
    void 형식이_틀리면_MALFORMED로_거절된다() {
        JwtException ex = assertThrows(JwtException.class, () -> provider.verify("not-a-jwt"));
        assertEquals(JwtException.Code.MALFORMED, ex.getCode());
    }
}
