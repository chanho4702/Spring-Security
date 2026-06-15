package com.study.springsecurity.jwt;

/**
 * JWT 검증 실패를 나타내는 예외. (4단계 그대로)
 * code 로 실패 원인을 구분해서, 화면에 "왜 실패했는지"를 보여줄 수 있게 한다.
 *
 * 5단계 참고: 이 예외는 이제 JwtAuthenticationFilter 안에서 잡혀,
 * Spring Security 의 AuthenticationEntryPoint 를 통해 401 JSON 으로 변환된다.
 */
public class JwtException extends RuntimeException {

    public enum Code {
        MALFORMED,     // 형식이 JWT(a.b.c)가 아님
        BAD_SIGNATURE, // 서명 불일치 → 누군가 내용을 위조함
        EXPIRED,       // 만료시간(exp)이 지남
        REVOKED        // 서명·만료는 멀쩡하지만 블랙리스트(jti)에 올라 무효화됨 (예: 로그아웃)
    }

    private final Code code;

    public JwtException(Code code, String message) {
        super(message);
        this.code = code;
    }

    public Code getCode() {
        return code;
    }
}
