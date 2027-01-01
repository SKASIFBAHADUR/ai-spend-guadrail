package com.spendguard.agent;

import com.spendguard.audit.AuditService;
import com.spendguard.common.ConflictException;
import com.spendguard.common.NotFoundException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.KeyFactory;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

@Service
public class AgentService {
    private final AgentRepository agents;
    private final AgentKeyRepository keys;
    private final AuditService audit;
    private final Clock clock;
    private final Duration keyOverlap;

    public AgentService(AgentRepository agents, AgentKeyRepository keys,
                        AuditService audit, Clock clock,
                        @Value("${app.agent.key-overlap:10m}") Duration keyOverlap) {
        if (keyOverlap.isNegative() || keyOverlap.compareTo(Duration.ofMinutes(10)) > 0) {
            throw new IllegalArgumentException("app.agent.key-overlap must be between 0 and 10 minutes");
        }
        this.agents = agents;
        this.keys = keys;
        this.audit = audit;
        this.clock = clock;
        this.keyOverlap = keyOverlap;
    }

    @Transactional
    public CreatedAgent create(UUID organizationId, UUID actorId, String name, String encodedPublicKey) {
        String publicKey = validatePublicKey(encodedPublicKey);
        if (agents.existsByOrganizationIdAndName(organizationId, name)) {
            throw new ConflictException("Agent name already exists");
        }

        Agent agent = new Agent(organizationId, name);
        try {
            agents.saveAndFlush(agent);
        } catch (DataIntegrityViolationException error) {
            if (hasConstraint(error, "agent_organization_id_name_key")) {
                throw new ConflictException("Agent name already exists");
            }
            throw error;
        }
        AgentKey key = keys.saveAndFlush(new AgentKey(agent.getId(), publicKey));
        audit.append(organizationId, "AGENT_CREATED", "USER", actorId, agent.getId(),
                "name=" + agent.getName() + ";keyId=" + key.getId());
        return new CreatedAgent(agent.getId(), key.getId());
    }

    @Transactional(readOnly = true)
    public List<AdminAgentView> list(UUID organizationId) {
        return agents.findAllByOrganizationIdOrderByCreatedAtDesc(organizationId).stream()
                .map(agent -> new AdminAgentView(agent.getId(), agent.getName(), agent.getStatus(),
                        keys.findAllByAgentIdOrderByCreatedAtDesc(agent.getId()).stream()
                                .map(key -> new AgentKeyView(key.getId(), key.getStatus(), key.getExpiresAt()))
                                .toList()))
                .toList();
    }

    @Transactional(readOnly = true)
    public List<PublicAgentView> activeAgents(UUID organizationId) {
        return agents.findAllByOrganizationIdAndStatusOrderByNameAsc(
                        organizationId, AgentStatus.ACTIVE).stream()
                .map(agent -> new PublicAgentView(agent.getId(), agent.getName()))
                .toList();
    }

    @Transactional
    public UUID rotateKey(UUID organizationId, UUID actorId, UUID agentId, String encodedPublicKey) {
        String publicKey = validatePublicKey(encodedPublicKey);
        Agent agent = lockAgent(organizationId, agentId);
        if (agent.getStatus() != AgentStatus.ACTIVE) {
            throw new ConflictException("Disabled agents cannot rotate keys");
        }
        if (keys.existsByAgentIdAndPublicKey(agentId, publicKey)) {
            throw new ConflictException("Public key is already registered to this agent");
        }

        Instant now = clock.instant();
        for (AgentKey current : keys.findAllByAgentIdAndStatus(agentId, AgentKeyStatus.ACTIVE)) {
            if (current.isCurrent()) {
                if (keyOverlap.isZero()) {
                    current.revoke();
                } else {
                    current.expireAt(now.plus(keyOverlap));
                }
            } else if (current.getExpiresAt() != null && current.getExpiresAt().isAfter(now)) {
                current.revoke();
            }
        }
        keys.flush();
        AgentKey next = keys.saveAndFlush(new AgentKey(agentId, publicKey));
        audit.append(organizationId, "AGENT_KEY_ROTATED", "USER", actorId, agentId,
                "keyId=" + next.getId());
        return next.getId();
    }

    @Transactional
    public void revokeKey(UUID organizationId, UUID actorId, UUID agentId, UUID keyId) {
        Agent agent = agents.findByIdAndOrganizationId(agentId, organizationId)
                .orElseThrow(() -> new NotFoundException("Agent not found"));
        AgentKey key = keys.findByIdAndAgentId(keyId, agent.getId())
                .orElseThrow(() -> new NotFoundException("Agent key not found"));
        if (key.getStatus() != AgentKeyStatus.REVOKED) {
            key.revoke();
            audit.append(organizationId, "AGENT_KEY_REVOKED", "USER", actorId, agentId,
                    "keyId=" + keyId);
        }
    }

    @Transactional
    public void disable(UUID organizationId, UUID actorId, UUID agentId) {
        Agent agent = lockAgent(organizationId, agentId);
        if (agent.getStatus() == AgentStatus.ACTIVE) {
            agent.disable();
            audit.append(organizationId, "AGENT_DISABLED", "USER", actorId, agentId,
                    "status=DISABLED");
        }
    }

    private Agent lockAgent(UUID organizationId, UUID agentId) {
        return agents.lockByIdAndOrganizationId(agentId, organizationId)
                .orElseThrow(() -> new NotFoundException("Agent not found"));
    }

    private String validatePublicKey(String encoded) {
        if (encoded == null || encoded.isBlank()) {
            throw new IllegalArgumentException("publicKey is required");
        }
        try {
            byte[] bytes = Base64.getDecoder().decode(encoded);
            KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(bytes));
            return Base64.getEncoder().encodeToString(bytes);
        } catch (Exception error) {
            throw new IllegalArgumentException("publicKey must be a Base64 SPKI Ed25519 public key");
        }
    }

    private boolean hasConstraint(Throwable error, String name) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause.getMessage() != null && cause.getMessage().contains(name)) return true;
        }
        return false;
    }

    public record CreatedAgent(UUID agentId, UUID keyId) {}
    public record AgentKeyView(UUID keyId, AgentKeyStatus status, Instant expiresAt) {}
    public record AdminAgentView(UUID id, String name, AgentStatus status, List<AgentKeyView> keys) {}
    public record PublicAgentView(UUID id, String name) {}
}
