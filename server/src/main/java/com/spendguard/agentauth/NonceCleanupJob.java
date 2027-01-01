package com.spendguard.agentauth;

import java.time.Clock;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Component
public class NonceCleanupJob {
    private final NonceService nonces;
    private final Clock clock;

    public NonceCleanupJob(NonceService nonces, Clock clock) {
        this.nonces = nonces; this.clock = clock;
    }

    @Scheduled(fixedDelay = 60_000)
    public void cleanExpiredNonces() {
        nonces.deleteExpired(clock.instant());
    }
}
