
package com.spendguard.identity;

import com.spendguard.audit.AuditService;
import com.spendguard.common.ConflictException;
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

    public UserController(
            AppUserRepository users,
            PasswordEncoder passwordEncoder,
            AuditService audit) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.audit = audit;
    }

    @GetMapping("/api/users/me")
    public Map<String, Object> me(
            @AuthenticationPrincipal AppPrincipal principal) {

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
            @RequestBody CreateUserRequest request) {

        if (request.email() == null || request.email().isBlank()
                || request.password() == null || request.password().isBlank()
                || request.role() == null) {
            throw new IllegalArgumentException(
                    "Email, password and role are required");
        }

        if (users.findByEmail(request.email()).isPresent()) {
            throw new ConflictException("Email already exists");
        }

        AppUser user = new AppUser(
                principal.getOrganizationId(),
                request.email(),
                passwordEncoder.encode(request.password()),
                request.role()
        );

        users.save(user);

        audit.append(
                principal.getOrganizationId(),
                "USER_CREATED",
                "USER",
                principal.getUserId(),
                user.getId(),
                "email=" + user.getEmail() + ";role=" + user.getRole()
        );

        return ResponseEntity.status(HttpStatus.CREATED).body(
                Map.of(
                        "id", user.getId(),
                        "email", user.getEmail(),
                        "role", user.getRole()
                )
        );
    }

    public record CreateUserRequest(
            String email,
            String password,
            Role role
    ) {}
}
