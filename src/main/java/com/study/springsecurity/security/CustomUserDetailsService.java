package com.study.springsecurity.security;

import com.study.springsecurity.domain.User;
import com.study.springsecurity.store.UserStore;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * ★5단계 핵심 부품: Spring Security 가 "이 사용자 누구야?"를 물어볼 때 답해주는 곳.
 *
 * 4단계와의 대비:
 *   - 4단계: AuthController.login() 이 UserStore.findByUsername + matches() 로 '직접' 비번을 대조했다.
 *   - 5단계: 로그인 시 AuthenticationManager 가 이 서비스를 호출해 사용자를 불러오고,
 *            비밀번호 대조는 DaoAuthenticationProvider 가 PasswordEncoder로 알아서 한다.
 *            우리는 "username으로 UserDetails(아이디·해시비번·권한)를 만들어 돌려주기"만 하면 된다.
 *
 * 권한 변환 규칙(중요): 우리가 저장한 role "USER"/"ADMIN" 을
 *   Spring Security 관례인 "ROLE_USER"/"ROLE_ADMIN" 권한으로 바꿔 담는다.
 *   → @PreAuthorize("hasRole('ADMIN')") 의 hasRole 은 자동으로 "ROLE_" 접두사를 붙여 비교한다.
 */
@Service
public class CustomUserDetailsService implements UserDetailsService {

    private final UserStore userStore;

    public CustomUserDetailsService(UserStore userStore) {
        this.userStore = userStore;
    }

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        User user = userStore.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("사용자를 찾을 수 없습니다: " + username));

        // org.springframework.security.core.userdetails.User (스프링이 제공하는 UserDetails 기본 구현)
        return org.springframework.security.core.userdetails.User
                .withUsername(user.username())
                .password(user.passwordHash())                 // 이미 BCrypt 해시 — 인코딩 다시 안 함
                .authorities(List.of(new org.springframework.security.core.authority.SimpleGrantedAuthority(
                        "ROLE_" + user.role())))
                .build();
    }
}
