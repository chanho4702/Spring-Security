package com.study.springsecurity.store;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * Access Token 블랙리스트. (4단계 그대로)
 *
 * 문제: Access Token은 자체검증(stateless)이라, 한 번 발급하면 만료 전까지 '못 막는' 게 본질이다.
 *       그런데 로그아웃이나 탈취 대응 땐 "지금 당장" 죽이고 싶다.
 * 해법: 토큰의 jti(고유 ID)를 Redis에 "무효"로 적어두고, 검증할 때마다 대조한다.
 *       TTL을 '남은 수명'만큼만 준다(만료되면 어차피 EXPIRED라 블랙리스트도 필요 없음).
 *
 * 5단계 참고: 이 isRevoked() 호출 위치가 인터셉터 → JwtAuthenticationFilter 로 옮겨갈 뿐,
 *            "필요할 때만 stateful" 이라는 트레이드오프는 그대로다.
 */
@Component
public class AccessTokenBlacklist {

    private static final Logger log = LoggerFactory.getLogger(AccessTokenBlacklist.class);

    private final StringRedisTemplate redis;

    public AccessTokenBlacklist(StringRedisTemplate redis) {
        this.redis = redis;
    }

    /** 이 jti를 무효로 등록. ttlSeconds = 토큰의 남은 수명(그 뒤엔 어차피 만료라 자동 정리됨). */
    public void revoke(String jti, long ttlSeconds) {
        if (jti == null || ttlSeconds <= 0) return;
        redis.opsForValue().set(blacklistKey(jti), "1", Duration.ofSeconds(ttlSeconds));
        log.debug("AT 블랙리스트 등록: jti={}, ttl={}s", jti, ttlSeconds);
    }

    /** 이 jti가 무효화됐는지? 검증 통과한 토큰이라도 여기서 걸리면 거절한다. */
    public boolean isRevoked(String jti) {
        return jti != null && Boolean.TRUE.equals(redis.hasKey(blacklistKey(jti)));
    }

    private String blacklistKey(String jti) {
        return "blacklist:" + jti;
    }
}
