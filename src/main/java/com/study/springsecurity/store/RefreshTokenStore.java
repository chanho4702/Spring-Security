package com.study.springsecurity.store;

import com.study.springsecurity.config.TokenProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;

/**
 * Refresh Token을 'Redis가 기억'하게 만든다(stateful). (4단계 그대로 — 회전/재사용탐지 메커니즘)
 *
 * Access Token(JWT)은 서버가 안 기억한다 → 자체검증으로 빠르지만, 한 번 발급하면 못 막는다.
 * Refresh Token은 정반대 → '불투명한 랜덤 문자열'을 Redis에 적어두고, 올 때마다 대조한다.
 *   → 서버가 기억하니까 언제든 지울 수 있다 = 무효화(revocation)가 가능하다.
 *
 * ── 저장 구조 ──────────────────────────────────────────────────────
 *   refresh:<tokenId>  = "<familyId>|<username>"   (TTL = RT 유효시간; 회전 후에도 남겨둠)
 *   family:<familyId>  = "<현재 유효한 tokenId>"    (이 포인터가 가리키는 토큰만 유효)
 *
 * ── 회전(rotate)과 재사용 탐지 ───────────────────────────────────────
 *   로그인 → A 발급, family→A
 *   /refresh(A) → B 발급, family→B   (A의 키는 일부러 안 지운다)
 *   누군가 또 A를 들고 오면 → family(B) ≠ A → "폐기된 옛 토큰이 또 왔다" = 탈취 의심!
 *       → 패밀리 전체를 폭파한다. 진짜 사용자도 강제 로그아웃되지만, 탈취를 막는 게 우선.
 */
@Component
public class RefreshTokenStore {

    private static final Logger log = LoggerFactory.getLogger(RefreshTokenStore.class);

    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private final SecureRandom random = new SecureRandom();

    private final StringRedisTemplate redis;
    private final Duration ttl;

    public RefreshTokenStore(StringRedisTemplate redis, TokenProperties props) {
        this.redis = redis;
        this.ttl = Duration.ofSeconds(props.refreshTokenValiditySeconds());
    }

    /** 발급 결과: 새 RT(tokenId)와, 그게 속한 패밀리/사용자. */
    public record Issued(String tokenId, String familyId, String username) {
        public String fingerprint() {
            return RefreshTokenStore.fingerprint(tokenId);
        }
    }

    /** 로그인 시: 새 패밀리를 만들고 첫 RT를 발급한다. */
    public Issued issue(String username) {
        String familyId = randomId();
        String tokenId = randomId();
        saveToken(tokenId, familyId, username);
        setFamilyPointer(familyId, tokenId);
        log.debug("RT 발급: user={}, family={}, tokenId={}", username, familyId, fingerprint(tokenId));
        return new Issued(tokenId, familyId, username);
    }

    /**
     * /refresh 시: 들고 온 RT를 검증하고 '회전'시킨다(옛 것 폐기 + 새 것 발급).
     * 재사용(이미 회전된 옛 RT)이 감지되면 패밀리 전체를 무효화하고 예외를 던진다.
     */
    public Issued rotate(String presentedTokenId) {
        String stored = redis.opsForValue().get(tokenKey(presentedTokenId));
        if (stored == null) {
            throw new RefreshTokenException(RefreshTokenException.Reason.INVALID,
                    "Refresh Token이 없거나 만료되었습니다 — 다시 로그인하세요");
        }
        String[] meta = stored.split("\\|", 2);   // "familyId|username"
        String familyId = meta[0];
        String username = meta[1];

        String currentTokenId = redis.opsForValue().get(familyKey(familyId));
        if (currentTokenId == null) {
            throw new RefreshTokenException(RefreshTokenException.Reason.REVOKED,
                    "이미 무효화된 세션의 토큰입니다 — 다시 로그인하세요");
        }
        if (!currentTokenId.equals(presentedTokenId)) {
            // ★ 재사용 탐지: 지금 살아있는 토큰은 currentTokenId인데, 폐기됐어야 할 옛 토큰이 들어왔다.
            revokeFamily(familyId);
            log.warn("RT 재사용 탐지! family={} 폭파. 들어온={}, 현재={}",
                    familyId, fingerprint(presentedTokenId), fingerprint(currentTokenId));
            throw new RefreshTokenException(RefreshTokenException.Reason.REUSE_DETECTED,
                    "재사용된(이미 폐기된) Refresh Token 감지 — 탈취 의심으로 세션 전체를 무효화했습니다");
        }

        // 정상 회전: 새 tokenId 발급 → 패밀리 포인터를 새 것으로 옮김.
        String newTokenId = randomId();
        saveToken(newTokenId, familyId, username);
        setFamilyPointer(familyId, newTokenId);
        log.debug("RT 회전: user={}, family={}, {} → {}",
                username, familyId, fingerprint(presentedTokenId), fingerprint(newTokenId));
        return new Issued(newTokenId, familyId, username);
    }

    /** 로그아웃: 이 RT가 속한 패밀리 전체를 무효화한다(현재 토큰 + 포인터 제거). */
    public void revokeByToken(String tokenId) {
        String stored = redis.opsForValue().get(tokenKey(tokenId));
        if (stored == null) return;
        String familyId = stored.split("\\|", 2)[0];
        revokeFamily(familyId);
        log.debug("RT 무효화(로그아웃): family={}", familyId);
    }

    /** 패밀리 포인터를 지운다 → 이 세션의 어떤 RT도 더는 회전 못 함. */
    private void revokeFamily(String familyId) {
        redis.delete(familyKey(familyId));
    }

    // ─────────────────────────── 내부 헬퍼 ───────────────────────────

    private void saveToken(String tokenId, String familyId, String username) {
        redis.opsForValue().set(tokenKey(tokenId), familyId + "|" + username, ttl);
    }

    private void setFamilyPointer(String familyId, String tokenId) {
        redis.opsForValue().set(familyKey(familyId), tokenId, ttl);
    }

    private String tokenKey(String tokenId)   { return "refresh:" + tokenId; }
    private String familyKey(String familyId) { return "family:" + familyId; }

    /** 추측 불가능한 랜덤 ID(256bit) → base64url. RT는 '의미 없는 무작위 문자열'이다(JWT 아님). */
    private String randomId() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return URL_ENCODER.encodeToString(bytes);
    }

    /** 화면 표시용 지문: 토큰 자체가 아니라 앞 8글자+길이만. */
    public static String fingerprint(String tokenId) {
        if (tokenId == null || tokenId.length() < 8) return "(없음)";
        return tokenId.substring(0, 8) + "…(" + tokenId.length() + "자)";
    }
}
