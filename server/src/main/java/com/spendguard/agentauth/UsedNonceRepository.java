package com.spendguard.agentauth;

import java.time.Instant;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface UsedNonceRepository
        extends JpaRepository<UsedNonce, UsedNonce.NonceId> {
    @Modifying
    @Query(value = """
            INSERT INTO used_nonce (agent_id, nonce, expires_at)
            VALUES (:agentId, :nonce, :expiresAt)
            ON CONFLICT (agent_id, nonce) DO NOTHING
            """, nativeQuery = true)
    int insertIfAbsent(@Param("agentId") UUID agentId, @Param("nonce") String nonce,
                       @Param("expiresAt") Instant expiresAt);

    long deleteByExpiresAtBefore(Instant cutoff);
}
