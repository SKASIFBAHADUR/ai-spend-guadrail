package com.spendguard.agentauth;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;
import java.io.Serializable;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

@Entity
@Table(name = "used_nonce")
@IdClass(UsedNonce.NonceId.class)
public class UsedNonce {
    @Id
    @Column(name = "agent_id", nullable = false)
    private UUID agentId;

    @Id
    @Column(nullable = false, length = 32)
    private String nonce;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    protected UsedNonce() {}

    public UsedNonce(UUID agentId, String nonce, Instant expiresAt) {
        this.agentId = agentId;
        this.nonce = nonce;
        this.expiresAt = expiresAt;
    }

    public static class NonceId implements Serializable {
        private UUID agentId;
        private String nonce;
        public NonceId() {}
        public NonceId(UUID agentId, String nonce) {
            this.agentId = agentId; this.nonce = nonce;
        }
        @Override public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof NonceId that)) return false;
            return Objects.equals(agentId, that.agentId) && Objects.equals(nonce, that.nonce);
        }
        @Override public int hashCode() { return Objects.hash(agentId, nonce); }
    }
}
