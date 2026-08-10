package com.example.wasproject.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;

@Component
public class JwtUtil {

    private final SecretKey key;

    public JwtUtil(@Value("${jwt.secret}") String secret) {
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
    }

    // 토큰 생성 (4시간 만료, role 부여)
    public String generateToken(String userId) {
        long expirationTime = 1000 * 60 * 60 * 4; // 4 hours

        return Jwts.builder()
                .claim("user_id", userId)
                .claim("role", "internal_staff")
                // expiration(...) 대신 setExpiration(...) 사용
                .setExpiration(new Date(System.currentTimeMillis() + expirationTime))
                .signWith(key)
                .compact();
    }

    // 토큰 검증 및 Claims(데이터) 추출
    public Claims validateToken(String token) {
        // 구버전(0.11.x) 호환 문법으로 변경
        return Jwts.parserBuilder()
                .setSigningKey(key)
                .build()
                .parseClaimsJws(token)
                .getBody();
    }
}