package com.spendguard.agentauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.spendguard.agent.Agent;
import com.spendguard.agent.AgentKey;
import com.spendguard.agent.AgentKeyRepository;
import com.spendguard.agent.AgentRepository;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class AgentSignatureVerifierTest {
    private static final UUID AGENT_ID =
            UUID.fromString("33333333-3333-3333-3333-333333333333");
    private static final UUID KEY_ID =
            UUID.fromString("44444444-4444-4444-4444-444444444444");
    private static final Instant NOW = Instant.parse("2027-01-01T10:00:00Z");
    private static final String TIME = "2027-01-01T10:00:00Z";
    private static final String NONCE = "000102030405060708090a0b0c0d0e0f";
    private static final String PRIVATE_KEY =
            "MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g";
    private static final String PUBLIC_KEY =
            "MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

    @Mock AgentRepository agents;
    @Mock AgentKeyRepository keys;
    @Mock NonceService nonces;

    private Agent agent;
    private AgentKey key;
    private AgentSignatureVerifier verifier;

    @BeforeEach
    void setUp() {
        agent = new Agent(UUID.randomUUID(), "test-agent");
        key = new AgentKey(AGENT_ID, PUBLIC_KEY);
        verifier = new AgentSignatureVerifier(agents, keys, nonces,
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @Test
    void acceptsMalformedIdempotencyValueWhenSignatureCoversRawValue() throws Exception {
        stubActiveAgentAndKey();
        String rawIdempotencyKey = "bad key";
        String signature = sign("GET", "/api/agent/listings", new byte[0], rawIdempotencyKey);
        when(nonces.claim(eq(AGENT_ID), eq(NONCE), eq(NOW.plusSeconds(120))))
                .thenReturn(true);

        UUID authenticated = verifier.authenticate("GET", "/api/agent/listings", new byte[0],
                AGENT_ID.toString(), KEY_ID.toString(), TIME, NONCE, signature,
                rawIdempotencyKey);

        assertEquals(AGENT_ID, authenticated);
    }

    @Test
    void rejectsReplayWhenNonceWasAlreadyClaimed() throws Exception {
        stubActiveAgentAndKey();
        String signature = sign("GET", "/api/agent/listings", new byte[0], null);
        when(nonces.claim(eq(AGENT_ID), eq(NONCE), eq(NOW.plusSeconds(120))))
                .thenReturn(false);

        assertThrows(InvalidAgentSignatureException.class,
                () -> verifier.authenticate("GET", "/api/agent/listings", new byte[0],
                        AGENT_ID.toString(), KEY_ID.toString(), TIME, NONCE, signature, null));
    }

    @Test
    void rejectsDisabledAgentBeforeClaimingNonce() throws Exception {
        when(agents.findById(AGENT_ID)).thenReturn(Optional.of(agent));
        agent.disable();
        String signature = sign("GET", "/api/agent/listings", new byte[0], null);

        assertThrows(InvalidAgentSignatureException.class,
                () -> verifier.authenticate("GET", "/api/agent/listings", new byte[0],
                        AGENT_ID.toString(), KEY_ID.toString(), TIME, NONCE, signature, null));
        verify(nonces, never()).claim(any(), any(), any());
    }

    @Test
    void rejectsOversizedBodyBeforeDatabaseLookups() {
        assertThrows(PayloadTooLargeException.class,
                () -> verifier.authenticate("POST", "/api/agent/payments",
                        new byte[16 * 1024 + 1], AGENT_ID.toString(), KEY_ID.toString(),
                        TIME, NONCE, "unused", null));
        verify(agents, never()).findById(any());
    }

    private void stubActiveAgentAndKey() {\n        when(agents.findById(AGENT_ID)).thenReturn(Optional.of(agent));\n        when(keys.findByIdAndAgentId(KEY_ID, AGENT_ID)).thenReturn(Optional.of(key));\n    }\n\n    private static String sign(String method, String path, byte[] body, String idempotency)
            throws Exception {
        var privateKey = KeyFactory.getInstance("Ed25519").generatePrivate(
                new PKCS8EncodedKeySpec(Base64.getDecoder().decode(PRIVATE_KEY)));
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(privateKey);
        signer.update(SignedRequestCanonicalizer.canonicalBytes(method, path, body,
                AGENT_ID, KEY_ID, TIME, NONCE, idempotency));
        return Base64.getEncoder().encodeToString(signer.sign());
    }
}
