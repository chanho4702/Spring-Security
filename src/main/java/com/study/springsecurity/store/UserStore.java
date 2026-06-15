package com.study.springsecurity.store;

import com.study.springsecurity.domain.User;
import jakarta.annotation.PostConstruct;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 인메모리 사용자 저장소. 앱을 끄면 사라진다(학습용).
 *
 * ★5단계 변화점: 비밀번호 인코더를 '직접 new' 하지 않고 스프링이 주입(@Bean)한다.
 *   - 4단계: UserStore가 BCryptPasswordEncoder를 스스로 생성하고 matches()로 직접 대조했다.
 *   - 5단계: 비밀번호 '대조'는 더 이상 여기서 안 한다 → Spring Security의
 *            DaoAuthenticationProvider 가 UserDetailsService(우리 CustomUserDetailsService)와
 *            PasswordEncoder(@Bean)를 써서 대신 해준다. UserStore는 '저장/조회'만 책임진다.
 *
 * 데모 계정 2개를 미리 넣어 둔다(권한 차이를 @PreAuthorize 로 시연하려고):
 *   - alice / password  → ROLE_USER
 *   - admin / admin     → ROLE_ADMIN
 */
@Component
public class UserStore {

    private final PasswordEncoder passwordEncoder;
    private final ConcurrentHashMap<String, User> users = new ConcurrentHashMap<>();

    public UserStore(PasswordEncoder passwordEncoder) {
        this.passwordEncoder = passwordEncoder;
    }

    @PostConstruct
    void seed() {
        save("alice", "password", "USER");
        save("admin", "admin", "ADMIN");
    }

    /** 회원가입 — 비밀번호는 BCrypt로 해싱해 저장. 이미 있으면 예외. */
    public User save(String username, String rawPassword, String role) {
        if (users.containsKey(username)) {
            throw new IllegalArgumentException("이미 존재하는 사용자입니다: " + username);
        }
        User user = new User(username, passwordEncoder.encode(rawPassword), role);
        users.put(username, user);
        return user;
    }

    public Optional<User> findByUsername(String username) {
        return Optional.ofNullable(users.get(username));
    }
}
