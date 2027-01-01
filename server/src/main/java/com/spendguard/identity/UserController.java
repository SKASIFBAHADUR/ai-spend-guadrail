package com.spendguard.identity;

import com.spendguard.audit.AuditService;
import com.spendguard.common.ConflictException;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
public class UserController {

    private final AppUserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final AuditService audit;

    public UserController(AppUserRepository users, PasswordEncoder passwordEncoder,
                          AuditService audit) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.audit = audit;
    }

    @GetMapping("/api/me")
    public Map<String, Object> me(@AuthenticationPrincipal AppPrincipal principal) {
        return Map.of(
                "id", principal.getUserId(),
                "email", principal.getUsername(),
                "role", principal.getAuthorities().iterator().next().getAuthority()
        );
    }

    @PostMapping("/api/admin/users")
    @Transactional
    public ResponseEntity<Map<String, Object>> create(
            @AuthenticationPrincipal AppPrincipal principal,
            @Valid @RequestBody CreateUserRequest request) {
        if (users.findByEmail(request.email()).isPresent()) {
            throw new ConflictException("Email already exists");
        }

        AppUser user = new AppUser(principal.getOrganizationId(), request.email(),
                passwordEncoder.encode(request.password()), request.role());
        try {
            // Flush exposes the unique-email race before appending the audit event.
            users.saveAndFlush(user);
        } catch (DataIntegrityViolationException e) {
            if (isEmailUniqueViolation(e)) {
                throw new ConflictException("Email already exists");
            }
            throw e;
        }

        audit.append(principal.getOrganizationId(), "USER_CREATED", "USER",
                principal.getUserId(), user.getId(),
                "email=" + user.getEmail() + ";role=" + user.getRole());

        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
                "id", user.getId(),
                "email", user.getEmail(),
                "role", user.getRole()
        ));
    }

    private boolean isEmailUniqueViolation(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause.getMessage() != null
                    && cause.getMessage().contains("app_user_email_key")) {
                return true;
            }
        }
        return false;
    }

    public record CreateUserRequest(
            @NotBlank @Email @Size(max = 200) String email,
            @NotBlank String password,
            @NotNull Role role
    ) {}
}