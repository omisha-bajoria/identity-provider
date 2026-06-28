package com.identityprovider.auth.controller;

import com.identityprovider.auth.service.AuthService;
import com.identityprovider.core.model.AuthToken;
import com.identityprovider.core.model.User;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;

/**
 * REST endpoints for authentication.
 *
 * Phase 1 endpoints (implement these first):
 *   POST /auth/register  — create a new user account
 *   POST /auth/login     — authenticate and receive a JWT
 *   GET  /auth/validate  — validate a JWT (used by other services)
 *   POST /auth/logout    — invalidate a session
 *
 * Phase 3 additions (add later):
 *   POST /auth/login     — same endpoint, but JWT is now PQC-signed
 *   GET  /auth/crypto-info — return which algorithms are active (useful for debugging)
 */
@RestController
@RequestMapping("/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    // ------------------------------------------------------------------
    // Register
    // ------------------------------------------------------------------

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    public RegisterResponse register(@Valid @RequestBody RegisterRequest request) {
        User user = authService.register(request.username(), request.email(), request.password());
        return new RegisterResponse(user.id().toString(), user.email(), user.status().name());
    }

    // ------------------------------------------------------------------
    // Login
    // ------------------------------------------------------------------

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(@Valid @RequestBody LoginRequest request) {
        AuthToken token = authService.login(request.username(), request.password());
        return ResponseEntity.ok(new LoginResponse(
                token.rawToken(),
                token.tokenType().name(),
                token.expiresAt().toString()
        ));
    }

    // ------------------------------------------------------------------
    // Validate — used by downstream services to check a bearer token
    // ------------------------------------------------------------------

    @GetMapping("/validate")
    public ResponseEntity<ValidateResponse> validate(
            @RequestHeader("Authorization") String authorizationHeader) {
        String token = extractBearer(authorizationHeader);
        AuthToken validated = authService.validate(token);
        return ResponseEntity.ok(new ValidateResponse(
                true,
                validated.subject(),
                validated.expiresAt().toString(),
                validated.tokenType().name()
        ));
    }

    // ------------------------------------------------------------------
    // Logout
    // ------------------------------------------------------------------

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@RequestHeader("Authorization") String authorizationHeader) {
        String token = extractBearer(authorizationHeader);
        authService.logout(token);
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private String extractBearer(String authorizationHeader) {
        if (authorizationHeader == null || !authorizationHeader.startsWith("Bearer ")) {
            throw new IllegalArgumentException("Missing or malformed Authorization header");
        }
        return authorizationHeader.substring(7);
    }

    // ------------------------------------------------------------------
    // Request / Response records (Java 16+ records are ideal for DTOs)
    // ------------------------------------------------------------------

    record RegisterRequest(
            @NotBlank @Size(min = 3, max = 50) String username,
            @NotBlank @Email String email,
            @NotBlank @Size(min = 12, message = "Password must be at least 12 characters") String password
    ) {}

    record RegisterResponse(String userId, String email, String status) {}

    record LoginRequest(
            @NotBlank String username,
            @NotBlank String password
    ) {}

    record LoginResponse(String token, String tokenType, String expiresAt) {}

    record ValidateResponse(boolean valid, String subject, String expiresAt, String tokenType) {}
}
