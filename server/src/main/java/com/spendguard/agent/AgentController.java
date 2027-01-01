package com.spendguard.agent;

import com.spendguard.identity.AppPrincipal;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
public class AgentController {
    private final AgentService service;

    public AgentController(AgentService service) {
        this.service = service;
    }

    @PostMapping("/api/admin/agents")
    public ResponseEntity<AgentService.CreatedAgent> create(
            @AuthenticationPrincipal AppPrincipal principal,
            @Valid @RequestBody CreateAgentRequest request) {
        AgentService.CreatedAgent created = service.create(principal.getOrganizationId(),
                principal.getUserId(), request.name().trim(), request.publicKey());
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping("/api/admin/agents")
    public List<AgentService.AdminAgentView> list(
            @AuthenticationPrincipal AppPrincipal principal) {
        return service.list(principal.getOrganizationId());
    }

    @PostMapping("/api/admin/agents/{id}/keys")
    public ResponseEntity<Map<String, UUID>> rotateKey(
            @AuthenticationPrincipal AppPrincipal principal,
            @PathVariable UUID id, @Valid @RequestBody RotateKeyRequest request) {
        UUID keyId = service.rotateKey(principal.getOrganizationId(), principal.getUserId(),
                id, request.publicKey());
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("keyId", keyId));
    }

    @PostMapping("/api/admin/agents/{id}/keys/{keyId}/revoke")
    public ResponseEntity<Void> revokeKey(
            @AuthenticationPrincipal AppPrincipal principal,
            @PathVariable UUID id, @PathVariable UUID keyId) {
        service.revokeKey(principal.getOrganizationId(), principal.getUserId(), id, keyId);
        return ResponseEntity.ok().build();
    }

    @PostMapping("/api/admin/agents/{id}/disable")
    public ResponseEntity<Void> disable(
            @AuthenticationPrincipal AppPrincipal principal, @PathVariable UUID id) {
        service.disable(principal.getOrganizationId(), principal.getUserId(), id);
        return ResponseEntity.ok().build();
    }

    @GetMapping("/api/agents")
    public List<AgentService.PublicAgentView> activeAgents(
            @AuthenticationPrincipal AppPrincipal principal) {
        return service.activeAgents(principal.getOrganizationId());
    }

    public record CreateAgentRequest(
            @NotBlank @Size(min = 1, max = 100) String name,
            @NotBlank String publicKey) {}

    public record RotateKeyRequest(@NotBlank String publicKey) {}
}
