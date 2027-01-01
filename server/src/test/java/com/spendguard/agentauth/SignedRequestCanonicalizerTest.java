package com.spendguard.agentauth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class SignedRequestCanonicalizerTest {
    private static final String PUBLIC_KEY =
            "MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
    private static final UUID AGENT =
            UUID.fromString("33333333-3333-3333-3333-333333333333");
    private static final UUID KEY =
            UUID.fromString("44444444-4444-4444-4444-444444444444");
    private static final String TIME = "2027-01-01T10:00:00Z";

    @Test
    void reproducesPostPaymentGoldenVector() throws Exception {
        byte[] body = ("{\"authorizationId\":\"11111111-1111-1111-1111-111111111111\","
                + "\"quoteId\":\"22222222-2222-2222-2222-222222222222\"}")
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        assertEquals("8abeb1a38d6133430bb9fbb6f1874b8477171a3be9955caa2d7f4f3fee7f7df5",
                SignedRequestCanonicalizer.bodyHash(body));
        byte[] canonical = SignedRequestCanonicalizer.canonicalBytes(
                "POST", "/api/agent/payments", body, AGENT, KEY, TIME,
                "000102030405060708090a0b0c0d0e0f", "demo-key-0001");
        assertValidSignature(canonical,
                "eAygJO603btDTIAwrSdlfIlex2pPQbdEJmhIwDYFqH6WuTEqThrbBYWGUXDsnmSdqMiD+0ClL7TCa1d49ahLBw==");
    }

    @Test
    void reproducesGetListingGoldenVectorWithTrailingNewline() throws Exception {
        byte[] canonical = SignedRequestCanonicalizer.canonicalBytes(
                "GET",
                "/api/agent/listings?origin=HYD&destination=DEL&date=2027-01-15",
                new byte[0], AGENT, KEY, TIME,
                "101112131415161718191a1b1c1d1e1f", null);
        assertTrue(new String(canonical, java.nio.charset.StandardCharsets.UTF_8)
                .endsWith("101112131415161718191a1b1c1d1e1f\n"));
        assertValidSignature(canonical,
                "CK+eGkU2/TLrMe/Yr3BqF2Q4NbVFEde2+yX9GQvucZ9bI7GE2tb3LvTWWl84cGeJvf2449QqLzzovv/sFMOlDg==");
    }

    private static void assertValidSignature(byte[] canonical, String signatureBase64)
            throws Exception {
        var key = KeyFactory.getInstance("Ed25519").generatePublic(
                new X509EncodedKeySpec(Base64.getDecoder().decode(PUBLIC_KEY)));
        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(key);
        verifier.update(canonical);
        assertTrue(verifier.verify(Base64.getDecoder().decode(signatureBase64)));
    }
}
