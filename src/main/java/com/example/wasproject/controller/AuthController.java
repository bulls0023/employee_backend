package com.example.wasproject.controller;

import com.example.wasproject.dto.LoginRequest;
import com.example.wasproject.security.JwtUtil;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api")
@RequiredArgsConstructor
public class AuthController {

    private final JwtUtil jwtUtil;

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody(required = false) LoginRequest loginRequest) {
        if (loginRequest != null && loginRequest.getUsername() != null && loginRequest.getPassword() != null) {
            String username = loginRequest.getUsername();

            // 토큰 생성
            String token = jwtUtil.generateToken(username);

            // 쿠키 생성 (HttpOnly, Secure, SameSite=None)
            ResponseCookie cookie = ResponseCookie.from("hospital_auth_token", token)
                    .httpOnly(true)
                    .secure(true) // 로컬 테스트 시 http를 쓴다면 잠시 false로 변경
                    .sameSite("None")
                    .path("/")
                    .maxAge(4 * 60 * 60) // 4시간
                    .build();

            Map<String, String> responseBody = new HashMap<>();
            responseBody.put("message", "로그인 성공");
            responseBody.put("user_id", username);

            System.out.println("[AUTH SUCCESS] '" + username + "' 로그인 완료 및 토큰 발급");

            return ResponseEntity.ok()
                    .header(HttpHeaders.SET_COOKIE, cookie.toString())
                    .body(responseBody);
        }

        System.out.println("[AUTH FAIL] 로그인 실패");
        Map<String, String> errorBody = new HashMap<>();
        errorBody.put("message", "아이디 또는 비밀번호가 올바르지 않습니다.");

        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(errorBody);
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout() {
        // 쿠키 만료를 통한 로그아웃 처리
        ResponseCookie cookie = ResponseCookie.from("hospital_auth_token", "")
                .httpOnly(true)
                .secure(true)
                .sameSite("None")
                .path("/")
                .maxAge(0) // 즉시 만료
                .build();

        Map<String, String> responseBody = new HashMap<>();
        responseBody.put("message", "로그아웃 되었습니다.");

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cookie.toString())
                .body(responseBody);
    }

    @GetMapping("/health")
    public ResponseEntity<?> healthCheck() {
        Map<String, String> responseBody = new HashMap<>();
        responseBody.put("status", "ok");
        responseBody.put("message", "Spring Boot WAS is running!");
        return ResponseEntity.ok(responseBody);
    }
}