package com.spendguard.agentauth;

import java.time.Instant;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UsedNonceRepository
        extends JpaRepository<UsedNonce, UsedNonce.NonceId> {
    long deleteByExpiresAtBefore(Instant cutoff);
}
