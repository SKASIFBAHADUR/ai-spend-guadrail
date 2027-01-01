package com.spendguard.agentauth;

import com.spendguard.agent.Agent;
import com.spendguard.agent.AgentKey;
import com.spendguard.agent.AgentKeyRepository;
import com.spendguard.agent.AgentKeyStatus;
import com.spendguard.agent.AgentRepository;
import com.spendguard.agent.AgentStatus;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.UUID;
import org.springframework.stereotype.Service;

@Service
public class AgentSignatureVerifier {
    private static final Duration CLOCK_SKEW = Duration.ofSeconds(60);
    private final AgentRepository agents;
    private final AgentKeyRepository keys;
    private final NonceService nonces;
    private final Clock clock;

    public AgentSignatureVerifier(AgentRepository agents, AgentKeyRepository keys,
                                  NonceService nonces, Clock clock) {
        this.agents = agents; this.keys = keys; this.nonces = nonces; this.clock = clock;
    }

    public UUID authenticate(String method, String pathAndQuery, byte[] body,
                             String agentHeader, String keyHeader, String timestampHeader,
                             String nonceHeader, String signatureHeader,
                             String idempotencyKey) {
        if (body.length > 16 * 1024) throw new PayloadTooLargeException();

        try {
            UUID agentId = canonicalUuid(agentHeader);
            UUID keyId = canonicalUuid(keyHeader);
            if (timestampHeader == null || !timestampHeader.matches(
                    "\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z"))
                throw new IllegalArgumentException();
            Instant timestamp = Instant.from(DateTimeFormatter.ISO_INSTANT.parse(timestampHeader));
            if (nonceHeader == null || !nonceHeader.matches("[0-9a-f]{32}"))
                throw new IllegalArgumentException();
            if (signatureHeader == null || signatureHeader.isBlank())
                throw new IllegalArgumentException();

            Agent agent = agents.findById(agentId)
                    .orElseThrow(InvalidAgentSignatureException::new);
            if (agent.getStatus() != AgentStatus.ACTIVE)
                throw new InvalidAgentSignatureException();
            AgentKey key = keys.findByIdAndAgentId(keyId, agentId)
                    .orElseThrow(InvalidAgentSignatureException::new);
            if (key.getStatus() != AgentKeyStatus.ACTIVE)
                throw new InvalidAgentSignatureException();
            Instant now = clock.instant();
            if (key.getExpiresAt() != null && !key.getExpiresAt().isAfter(now))
                throw new InvalidAgentSignatureException();
            if (Duration.between(timestamp, now).abs().compareTo(CLOCK_SKEW) > 0)
                throw new InvalidAgentSignatureException();

            byte[] signatureBytes = Base64.getDecoder().decode(signatureHeader);
            byte[] publicKeyBytes = Base64.getDecoder().decode(key.getPublicKey());
            var publicKey = KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(publicKeyBytes));
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(publicKey);
            verifier.update(SignedRequestCanonicalizer.canonicalBytes(
                    method, pathAndQuery, body, agentId, keyId, timestampHeader,
                    nonceHeader, idempotencyKey));
            if (!verifier.verify(signatureBytes)) throw new InvalidAgentSignatureException();
            if (!nonces.claim(agentId, nonceHeader, timestamp.plusSeconds(120)))
                throw new InvalidAgentSignatureException();
            return agentId;
        } catch (InvalidAgentSignatureException e) {
            throw e;
        } catch (IllegalArgumentException | DateTimeException | GeneralSecurityException e) {
            throw new InvalidAgentSignatureException();
        }
    }

    private static UUID canonicalUuid(String value) {
        if (value == null) throw new IllegalArgumentException();
        UUID id = UUID.fromString(value);
        if (!id.toString().equals(value)) throw new IllegalArgumentException();
        return id;
    }
}
