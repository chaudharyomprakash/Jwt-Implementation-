package com.coding.jwt.repo;

import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

import com.coding.jwt.model.RefreshToken;
import com.coding.jwt.model.User;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long>{

	Optional<RefreshToken> findByToken(String token);
    int deleteByUser(User user);
}
