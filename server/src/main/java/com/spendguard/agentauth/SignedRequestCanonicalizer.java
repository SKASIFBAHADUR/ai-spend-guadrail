package com.spendguard.agentauth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.UUID;

public final class SignedRequestCanonicalizer {
    private SignedRequestCanonicalizer() {}

    public static String bodyHash(byte[] body) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(body));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

    public static byte[] canonicalBytes(String method, String pathAndQuery,
                                        byte[] body, UUID agentId, UUID keyId,
                                        String timestamp, String nonce,
                                        String idempotencyKey) {
        String canonical = method.toUpperCase(java.util.Locale.ROOT) + "\n"
                + pathAndQuery + "\n"
                + bodyHash(body) + "\n"
                + agentId.toString().toLowerCase(java.util.Locale.ROOT) + "\n"
                + keyId.toString().toLowerCase(java.util.Locale.ROOT) + "\n"
                + timestamp + "\n"
                + nonce + "\n"
                + (idempotencyKey == null ? "" : idempotencyKey);
        return canonical.getBytes(StandardCharsets.UTF_8);
    }
}
