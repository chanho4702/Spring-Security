# Spring Security 이관 실습 (로드맵 5단계)

4단계 `tokenSecurity`에서 **직접 만든 Bearer 인터셉터/검증**을 **Spring Security**로 이관한 실습.
> OncePerRequestFilter · UserDetailsService · AuthenticationManager · Method Security · 401 vs 403

스택: Spring Boot 4.0.6 / Java 24 / Thymeleaf / **Redis(Docker)** / **Spring Security**.
토큰 회전·재사용 탐지·블랙리스트(4단계)는 **그대로 유지**하고, 인증/인가의 '뼈대'만 표준 부품으로 교체했다.

---

## 한 장 요약: 4단계 → 5단계 무엇이 바뀌었나

| 관심사 | 4단계 (직접 구현) | 5단계 (Spring Security) |
|---|---|---|
| Bearer 검증 위치 | `BearerAuthInterceptor` (HandlerInterceptor) | `JwtAuthenticationFilter` (**OncePerRequestFilter**) |
| 보호 경로 지정 | `WebConfig` 인터셉터 등록 | `SecurityConfig`의 `authorizeHttpRequests` |
| 신원 전달 | `request.setAttribute("claims", …)` | `SecurityContextHolder`의 `Authentication` |
| 비밀번호 대조 | `UserStore.matches()` 직접 | `AuthenticationManager` + `UserDetailsService` |
| 로그인 실패 처리 | `GlobalExceptionHandler` | 컨트롤러 밖 인증실패는 그대로, 로그인 실패는 `AuthenticationException`→401 |
| 인증 실패 응답(401) | 핸들러가 JSON 변환 | **`AuthenticationEntryPoint`** |
| 권한 부족 응답(403) | (없었음) | **`AccessDeniedHandler`** |
| 권한 기반 보호 | (없었음) | **`@PreAuthorize`** (Method Security) |

**핵심 통찰**: 알맹이(`JwtProvider`로 JWT를 직접 발급/검증, Redis로 RT 회전/무효화)는 4단계 그대로다.
바뀐 건 "그 알맹이를 **누가, 언제, 어떤 표준 자리에서** 호출하느냐"이다.

---

## 실행

```powershell
# 1) Redis 기동 (호스트 6380 → 컨테이너 6379)
docker compose up -d

# 2) 앱 실행
$env:JAVA_HOME = "C:\Program Files\Java\jdk-24"
.\gradlew.bat bootRun
#  → http://localhost:8080
```

데모 계정:
- `alice / password` → **ROLE_USER**
- `admin / admin` → **ROLE_ADMIN**

Redis 안을 직접 들여다보며 개념 확인(4단계와 동일):
```powershell
docker exec -it security-redis redis-cli
> KEYS *                  # refresh:<id> / family:<id> / blacklist:<jti>
> TTL refresh:<id>        # 남은 수명(초) = 토큰 만료가 곧 TTL
```

---

## 요청이 흐르는 길 (Security 필터 체인)

```
요청 → [JwtAuthenticationFilter] ── Bearer AT 있으면 검증 → 통과 시 SecurityContext에 Authentication 저장
                │ (토큰 없음 → 그냥 통과)        │ (토큰 있는데 검증 실패 → 401 JSON, 체인 끊음)
                ▼
       [authorizeHttpRequests] ── permitAll(/, /api/auth/**) / authenticated(/api/me, /api/admin)
                │ (인증 안 됨 → AuthenticationEntryPoint = 401)
                ▼
        [컨트롤러 도달] ── @PreAuthorize("hasRole('ADMIN')") 검사
                          (권한 부족 → AccessDeniedHandler = 403)
```

## 401 vs 403 — 5단계의 새 구분

- **401 Unauthorized** : "너 누군지 모르겠다" (토큰 없음/만료/위조/블랙리스트) → `AuthenticationEntryPoint`
- **403 Forbidden** : "누군진 알겠는데 권한이 없다" (USER가 ADMIN 리소스 호출) → `AccessDeniedHandler`

화면 ⑤번 카드에서 `alice`(403) ↔ `admin`(200)으로 직접 비교해 본다.

---

## 화면(브라우저)에서 보는 것

아래는 `http://localhost:8080` 실습 페이지 전체 모습이다. 7개 카드(①~⑦)가 위 필터 체인의 각 단계를 그대로 눈으로 따라가게 구성돼 있다.

![Spring Security 이관 실습 5단계 화면](Spring-Security-실습-5단계-.png)

1. **로그인** — `AuthenticationManager`로 인증 → AT(본문) + RT(쿠키) 발급
2. **저장위치 탐정** — `document.cookie`에 RT가 안 보임(HttpOnly)
3. **AT 해부 + 30초 카운트다운** — payload의 `role`/`jti` 확인
4. **보호 API 호출 & 회전** — 검증을 이제 **Security 필터**가 수행, `SecurityContext`에 인증 저장
5. **★ 권한 기반 접근(@PreAuthorize)** — `/api/admin` 호출: USER→403, ADMIN→200
6. **재사용 탐지 시뮬레이션** — 탈취→재사용→패밀리 폭파 (4단계 그대로)
7. **로그아웃 무효화 확인** — 로그아웃한 AT로 호출 → REVOKED / 폐기된 RT로 갱신 → 거절

---

## 코드 지도

| 파일 | 역할 | 4단계 대응 |
|------|------|-----------|
| `config/SecurityConfig` | ⭐ SecurityFilterChain · 빈(PasswordEncoder/AuthenticationManager) · @EnableMethodSecurity | `WebConfig` |
| `security/JwtAuthenticationFilter` | ⭐ Bearer 검증 + 블랙리스트 → SecurityContext 채움 | `BearerAuthInterceptor` |
| `security/CustomUserDetailsService` | username → UserDetails(권한 ROLE_*) | (`UserStore.matches`) |
| `security/RestAuthenticationEntryPoint` | 인증 실패 → 401 JSON | `GlobalExceptionHandler.handleJwt` |
| `security/RestAccessDeniedHandler` | 권한 부족 → 403 JSON | (신규) |
| `controller/AuthController` | login은 `AuthenticationManager`에 위임 / refresh·logout·demo는 그대로 | 동일 |
| `controller/MeController` | `Authentication`에서 신원 읽기 | request 속성에서 읽음 |
| `controller/AdminController` | `@PreAuthorize("hasRole('ADMIN')")` 시연 | (신규) |
| `jwt/JwtProvider` | JWT 직접 발급·검증 | 그대로 |
| `store/RefreshTokenStore` | RT 회전·재사용탐지·패밀리무효화 (Redis) | 그대로 |
| `store/AccessTokenBlacklist` | AT jti 블랙리스트 (Redis) | 그대로 |
| `web/RefreshCookieFactory` | RT HttpOnly 쿠키 | 그대로 |

## 다음 단계(아이디어)
- OAuth2 / 소셜 로그인(`spring-security-oauth2-client`)
- 권한 계층(RoleHierarchy), 메서드 보안 심화(`@PostAuthorize`, `@PreFilter`)
- JWT 라이브러리(`oauth2-resource-server` + `JwtDecoder`)로 직접 구현 대체
