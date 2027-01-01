package com.spendguard.agentauth;

import java.time.Instant;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class NonceService {
    private final UsedNonceRepository nonces;

    public NonceService(UsedNonceRepository nonces) {
        this.nonces = nonces;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public boolean claim(UUID agentId, String nonce, Instant expiresAt) {
        return nonces.insertIfAbsent(agentId, nonce, expiresAt) == 1;
    }

    @Transactional
    public long deleteExpired(Instant now) {
        return nonces.deleteByExpiresAtBefore(now);
    }
}
