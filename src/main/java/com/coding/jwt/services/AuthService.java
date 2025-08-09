package com.coding.jwt.services;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import com.coding.jwt.dto.AuthRequest;
import com.coding.jwt.dto.AuthResponse;
import com.coding.jwt.dto.RegisterRequest;
import com.coding.jwt.model.RefreshToken;
import com.coding.jwt.model.Role;
import com.coding.jwt.model.User;
import com.coding.jwt.repo.UserRepository;
import com.coding.jwt.utils.JwtUtil;

@Service
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtUtil jwtUtil;
    private final RefreshTokenService refreshTokenService;

    public AuthService(AuthenticationManager authenticationManager, UserRepository userRepository,
                       PasswordEncoder passwordEncoder, JwtUtil jwtUtil,
                       RefreshTokenService refreshTokenService) {
        this.authenticationManager = authenticationManager;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtUtil = jwtUtil;
        this.refreshTokenService = refreshTokenService;
    }

    public AuthResponse authenticate(AuthRequest request) {
        var auth = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.username(), request.password())
        );

        var user = userRepository.findByUsername(request.username()).orElseThrow();
        List<String> roles = user.getRoles().stream().map(Role::name).collect(Collectors.toList());

        String accessToken = jwtUtil.generateAccessToken(user.getUsername(), roles);
        RefreshToken refreshToken = refreshTokenService.createRefreshToken(user);

        return new AuthResponse(accessToken, refreshToken.getToken());
    }

    public AuthResponse register(RegisterRequest request) {
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new RuntimeException("Username is already taken");
        }

        User user = new User();
        user.setUsername(request.getUsername());
        user.setPassword(passwordEncoder.encode(request.getPassword()));

        Set<Role> roles = request.getRoles() == null || request.getRoles().isEmpty()
                ? Set.of(Role.ROLE_USER)
                : request.getRoles().stream().map(r -> Role.valueOf(r)).collect(Collectors.toSet());

        user.setRoles(roles);
        userRepository.save(user);

        List<String> roleNames = roles.stream().map(Role::name).collect(Collectors.toList());
        String accessToken = jwtUtil.generateAccessToken(user.getUsername(), roleNames);
        RefreshToken refreshToken = refreshTokenService.createRefreshToken(user);
        return new AuthResponse(accessToken, refreshToken.getToken());
    }
}