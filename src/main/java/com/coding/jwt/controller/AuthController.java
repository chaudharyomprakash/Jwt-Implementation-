package com.coding.jwt.controller;

import java.util.Optional;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.coding.jwt.dto.AuthRequest;
import com.coding.jwt.dto.AuthResponse;
import com.coding.jwt.dto.RegisterRequest;
import com.coding.jwt.dto.TokenRefreshRequest;
import com.coding.jwt.model.RefreshToken;
import com.coding.jwt.services.AuthService;
import com.coding.jwt.services.RefreshTokenService;
import com.coding.jwt.utils.JwtUtil;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

	private final AuthService authService;
	private final RefreshTokenService refreshTokenService;
	private final JwtUtil jwtUtil;

	public AuthController(AuthService authService, RefreshTokenService refreshTokenService, JwtUtil jwtUtil) {
		this.authService = authService;
		this.refreshTokenService = refreshTokenService;
		this.jwtUtil = jwtUtil;
	}

	@PostMapping("/login")
	public ResponseEntity<AuthResponse> login(@RequestBody AuthRequest request) {
		return ResponseEntity.ok(authService.authenticate(request));
	}

	@PostMapping("/register")
	public ResponseEntity<AuthResponse> register(@RequestBody RegisterRequest request) {
		return ResponseEntity.ok(authService.register(request));
	}

	@PostMapping("/refresh")
	    public ResponseEntity<?> refreshToken(@RequestBody TokenRefreshRequest request) {
	        String requestRefreshToken = request.getRefreshToken();

	        return refreshTokenService.findByToken(requestRefreshToken)
	                .map(refreshTokenService::verifyExpiration)
	                .map(RefreshToken::getUser)
	                .map(user -> {
	                    var roles = user.getRoles().stream().map(Enum::name).toList();
	                    String token = jwtUtil.generateAccessToken(user.getUsername(), roles);
	                    return ResponseEntity.ok(new AuthResponse(token, requestRefreshToken));
	                }).orElseGet(null);
	    }

	@PostMapping("/logout")
	public ResponseEntity<?> logout(Authentication authentication) {
		if (authentication == null)
			return ResponseEntity.badRequest().body("Not logged in");
		String username = authentication.getName();
		return ResponseEntity.ok("Logged out successfully");
	}
}