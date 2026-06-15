package com.study.springsecurity.domain;

/**
 * 학습용 사용자. DB 없이 메모리에만 둔다.
 *
 * @param username     로그인 아이디
 * @param passwordHash BCrypt로 해싱된 비밀번호
 * @param role         권한 (예: USER, ADMIN) — Spring Security 권한(ROLE_*)과 JWT role 클레임의 원천
 */
public record User(String username, String passwordHash, String role) {
}
