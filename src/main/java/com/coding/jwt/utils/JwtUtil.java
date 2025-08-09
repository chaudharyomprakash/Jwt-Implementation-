
package com.coding.jwt.utils;

import java.security.Key;
import java.sql.Date;
import java.util.List;
import java.util.stream.Collectors;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import javax.crypto.SecretKey;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;

@Component
public class JwtUtil {

	private final SecretKey key;
	private final long accessTokenExpirationMs;
	public JwtUtil(@Value("${app.jwt.secret}") String secret,	@Value("${app.jwt.access-token-expiration-ms}") long accessTokenExpirationMs) {
		this.key = Keys.hmacShaKeyFor(secret.getBytes());
		this.accessTokenExpirationMs = accessTokenExpirationMs;
	}

	public String generateAccessToken(String username, List<String> roles) {
		long now = System.currentTimeMillis();
		return Jwts.builder().setSubject(username).claim("roles", roles).setIssuedAt(new Date(now))
				.setExpiration(new Date(now + accessTokenExpirationMs)).signWith(key, SignatureAlgorithm.HS256)
				.compact();
	}

	public boolean validateToken(String token) {
		try {
			Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token);
			return true;
		} catch (JwtException | IllegalArgumentException ex) {
			return false;
		}
	}

	public String getUsernameFromToken(String token) {
		return Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody().getSubject();
	}

	@SuppressWarnings("unchecked")
	public List<String> getRolesFromToken(String token) {
		var claims = Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody();

		var rolesObj = claims.get("roles");
		if (rolesObj instanceof java.util.List) {
			return ((java.util.List<?>) rolesObj).stream().map(Object::toString).collect(Collectors.toList());
		}
		return List.of();
	}
}
