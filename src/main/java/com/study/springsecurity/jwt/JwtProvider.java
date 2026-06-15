package com.study.springsecurity.jwt;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.study.springsecurity.config.TokenProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * ★ 3·4단계 그대로: 라이브러리(jjwt 등) 없이 JWT를 직접 만들고 검증한다.
 *
 * 5단계가 되어도 JWT '발급/검증의 알맹이'는 여기 그대로다. 바뀌는 건
 * "이 verify()를 누가, 언제 호출하느냐"이다:
 *   - 4단계: BearerAuthInterceptor(HandlerInterceptor)가 호출
 *   - 5단계: JwtAuthenticationFilter(OncePerRequestFilter)가 호출 → 결과를 SecurityContext에 담는다
 *
 * JWT 한 줄의 정체:
 *     base64url(헤더 JSON) . base64url(페이로드 JSON) . base64url(서명)
 *  - Header  : 서명 알고리즘 정보            예) {"alg":"HS256","typ":"JWT"}
 *  - Payload : 담고 싶은 내용(클레임)        예) {"sub":"alice","exp":172...}
 *  - Signature : HMAC-SHA256( "1부.2부", 비밀키 )  → 위조 방지용 도장
 */
@Component
public class JwtProvider {

    private static final Logger log = LoggerFactory.getLogger(JwtProvider.class);

    private static final String HMAC_ALGORITHM = "HmacSHA256"; // HS256
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder URL_DECODER = Base64.getUrlDecoder();

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final TokenProperties props;

    public JwtProvider(TokenProperties props) {
        this.props = props;
    }

    /**
     * 토큰 발급.
     *
     * @param subject     누구의 토큰인가 (보통 사용자명/ID) → payload 의 sub
     * @param extraClaims 추가로 담을 정보 (예: role)
     * @return JWT 문자열 (a.b.c)
     */
    public String issue(String subject, Map<String, Object> extraClaims) {
        long now = Instant.now().getEpochSecond();
        long exp = now + props.accessTokenValiditySeconds();

        // 1) 헤더 — 어떤 알고리즘으로 서명했는지 알려준다.
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "HS256");
        header.put("typ", "JWT");

        // 2) 페이로드(클레임) — 표준 클레임 + 우리가 담고 싶은 값
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("iss", props.issuer());   // issuer  : 발급자
        payload.put("sub", subject);           // subject : 토큰 주체(사용자)
        payload.put("iat", now);               // issued at : 발급 시각(epoch seconds)
        payload.put("exp", exp);               // expiration : 만료 시각(epoch seconds)
        // jti(JWT ID) : 이 토큰 하나하나를 구별하는 고유 ID → 블랙리스트(무효화)의 열쇠
        payload.put("jti", UUID.randomUUID().toString());
        if (extraClaims != null) {
            payload.putAll(extraClaims);
        }

        // 3) 1부.2부 까지 만들고, 그걸 통째로 HMAC 서명 → 3부
        String headerPart = base64UrlJson(header);
        String payloadPart = base64UrlJson(payload);
        String signingInput = headerPart + "." + payloadPart;
        String signaturePart = sign(signingInput);

        String token = signingInput + "." + signaturePart;
        log.debug("JWT 발급: sub={}, exp={}, token={}", subject, exp, token);
        return token;
    }

    /**
     * 토큰 검증. 통과하면 payload(클레임 Map)를 돌려주고, 실패하면 JwtException 을 던진다.
     *
     * 검증 순서:
     *   1) a.b.c 형식인가?
     *   2) 서명이 맞는가? (내가 같은 키로 다시 계산한 서명 == 토큰의 3부)  → 위조 탐지
     *   3) 아직 만료 전인가? (exp > now)
     */
    public Map<String, Object> verify(String token) {
        if (token == null || token.isBlank()) {
            throw new JwtException(JwtException.Code.MALFORMED, "토큰이 비어 있습니다");
        }
        String[] parts = token.split("\\.");
        if (parts.length != 3) {
            throw new JwtException(JwtException.Code.MALFORMED,
                    "JWT는 점(.)으로 구분된 3부분이어야 합니다 (현재 " + parts.length + "부분)");
        }

        // 2) 서명 재계산 후 비교. 받은 1부.2부로 내가 다시 서명을 만들어 본다.
        String signingInput = parts[0] + "." + parts[1];
        String expectedSignature = sign(signingInput);
        // 타이밍 공격 방지를 위해 상수시간 비교 사용
        boolean signatureOk = MessageDigest.isEqual(
                expectedSignature.getBytes(StandardCharsets.UTF_8),
                parts[2].getBytes(StandardCharsets.UTF_8));
        if (!signatureOk) {
            throw new JwtException(JwtException.Code.BAD_SIGNATURE,
                    "서명이 일치하지 않습니다 — 내용이 위조되었거나 키가 다릅니다");
        }

        // 3) 만료 확인
        Map<String, Object> payload = decodePayload(parts[1]);
        long exp = ((Number) payload.getOrDefault("exp", 0)).longValue();
        long now = Instant.now().getEpochSecond();
        if (now >= exp) {
            throw new JwtException(JwtException.Code.EXPIRED,
                    "토큰이 만료되었습니다 (exp=" + exp + ", now=" + now + ")");
        }

        log.debug("JWT 검증 성공: sub={}", payload.get("sub"));
        return payload;
    }

    /** payload 부분만 따로 디코드해서 보고 싶을 때 사용 (서명/만료 검사 없이 '내용만' 열어보기). */
    public Map<String, Object> decodePayload(String payloadPart) {
        try {
            byte[] json = URL_DECODER.decode(payloadPart);
            //noinspection unchecked
            return objectMapper.readValue(json, Map.class);
        } catch (Exception e) {
            throw new JwtException(JwtException.Code.MALFORMED, "페이로드를 해석할 수 없습니다: " + e.getMessage());
        }
    }

    // ─────────────────────────── 내부 헬퍼 ───────────────────────────

    /** 객체 → JSON → Base64Url 문자열 */
    private String base64UrlJson(Map<String, Object> map) {
        try {
            byte[] json = objectMapper.writeValueAsBytes(map);
            return URL_ENCODER.encodeToString(json);
        } catch (Exception e) {
            throw new IllegalStateException("JSON 직렬화 실패", e);
        }
    }

    /** "1부.2부" 문자열을 비밀키로 HMAC-SHA256 서명하고 Base64Url로 인코딩 */
    private String sign(String signingInput) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            SecretKeySpec keySpec = new SecretKeySpec(
                    props.secret().getBytes(StandardCharsets.UTF_8), HMAC_ALGORITHM);
            mac.init(keySpec);
            byte[] signatureBytes = mac.doFinal(signingInput.getBytes(StandardCharsets.UTF_8));
            return URL_ENCODER.encodeToString(signatureBytes);
        } catch (Exception e) {
            throw new IllegalStateException("HMAC 서명 실패", e);
        }
    }
}
