package com.spendguard.agent;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "agent_key")
public class AgentKey {
    @Id
    private UUID id;

    @Column(name = "agent_id", nullable = false)
    private UUID agentId;

    @Column(name = "public_key", nullable = false, columnDefinition = "text")
    private String publicKey;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private AgentKeyStatus status;

    @Column(name = "expires_at")
    private Instant expiresAt;

    @Column(name = "created_at", insertable = false, updatable = false)
    private Instant createdAt;

    protected AgentKey() {}

    public AgentKey(UUID agentId, String publicKey) {
        this.id = UUID.randomUUID();
        this.agentId = agentId;
        this.publicKey = publicKey;
        this.status = AgentKeyStatus.ACTIVE;
    }

    public UUID getId() { return id; }
    public UUID getAgentId() { return agentId; }
    public String getPublicKey() { return publicKey; }
    public AgentKeyStatus getStatus() { return status; }
    public Instant getExpiresAt() { return expiresAt; }

    public void expireAt(Instant expiresAt) {
        this.expiresAt = expiresAt;
    }

    public void revoke() {
        this.status = AgentKeyStatus.REVOKED;
        this.expiresAt = null;
    }

    public boolean isCurrent() {
        return status == AgentKeyStatus.ACTIVE && expiresAt == null;
    }
}
