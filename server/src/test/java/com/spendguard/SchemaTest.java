package com.spendguard;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertThrows;

@SpringBootTest
@Import(TestcontainersConfiguration.class)
@Transactional
class SchemaTest {

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void organizationCannotOverspend() {

        UUID organizationId = UUID.randomUUID();

        assertThrows(DataIntegrityViolationException.class, () ->
                jdbcTemplate.update("""
                    INSERT INTO organization
                    (id, name, budget_paise, spent_paise, reserved_paise)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                        organizationId,
                        "Test Organization",
                        10000L,
                        8000L,
                        3000L
                )
        );
    }


    @Test
    void duplicateIdempotencyKeyIsRejected() {

        UUID organizationId = UUID.randomUUID();
        UUID agentId = UUID.randomUUID();

        jdbcTemplate.update("""
        INSERT INTO organization (id, name, budget_paise)
        VALUES (?, ?, ?)
        """, organizationId, "Idempotency Test Org", 100000L);

        jdbcTemplate.update("""
        INSERT INTO agent (id, organization_id, name, status)
        VALUES (?, ?, ?, ?)
        """, agentId, organizationId, "Test Agent", "ACTIVE");

        String transactionSql = """
        INSERT INTO payment_transaction (
            id, organization_id, agent_id,
            idempotency_key, request_hash, provider_reference,
            decision, reservation_status, status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """;

        jdbcTemplate.update(
                transactionSql,
                UUID.randomUUID(), organizationId, agentId,
                "idem-key-001", "hash-001", "provider-ref-001",
                "APPROVED", "NONE", "REJECTED"
        );

        assertThrows(DataIntegrityViolationException.class, () ->
                jdbcTemplate.update(
                        transactionSql,
                        UUID.randomUUID(), organizationId, agentId,
                        "idem-key-001", "hash-002", "provider-ref-002",
                        "APPROVED", "NONE", "REJECTED"
                )
        );
    }

    @Test
    void twoActiveAuthorizationsForOneTaskAreRejected() {

        UUID organizationId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        UUID agentId = UUID.randomUUID();
        UUID taskId = UUID.randomUUID();

        jdbcTemplate.update("""
        INSERT INTO organization (id, name, budget_paise)
        VALUES (?, ?, ?)
        """, organizationId, "Authorization Test Org", 100000L);

        jdbcTemplate.update("""
        INSERT INTO app_user
        (id, organization_id, email, password_hash, role)
        VALUES (?, ?, ?, ?, ?)
        """, userId, organizationId, "auth-test@example.com",
                "test-hash", "ADMIN");

        jdbcTemplate.update("""
        INSERT INTO agent (id, organization_id, name, status)
        VALUES (?, ?, ?, ?)
        """, agentId, organizationId, "Authorization Agent", "ACTIVE");

        jdbcTemplate.update("""
        INSERT INTO task (
            id, organization_id, owner_id, category, operation,
            origin, destination, travel_date, budget_paise, status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, taskId, organizationId, userId, "FLIGHT", "BOOK",
                "HYD", "DEL", java.sql.Date.valueOf("2027-01-15"),
                50000L, "OPEN");

        String authorizationSql = """
        INSERT INTO spend_authorization (
            id, organization_id, task_id, agent_id,
            signed_payload, signature, key_id,
            max_paise, max_payments, status, expires_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """;

        jdbcTemplate.update(
                authorizationSql,
                UUID.randomUUID(), organizationId, taskId, agentId,
                "payload-1", "signature-1", "key-1",
                20000L, 2, "ACTIVE",
                java.sql.Timestamp.valueOf("2027-12-31 23:59:59")
        );

        assertThrows(DataIntegrityViolationException.class, () ->
                jdbcTemplate.update(
                        authorizationSql,
                        UUID.randomUUID(), organizationId, taskId, agentId,
                        "payload-2", "signature-2", "key-2",
                        20000L, 2, "ACTIVE",
                        java.sql.Timestamp.valueOf("2027-12-31 23:59:59")
                )
        );
    }



    @Test
    void twoLiveTransactionsForOneQuoteAreRejected() {

        UUID organizationId = UUID.randomUUID();
        UUID agentId = UUID.randomUUID();
        UUID merchantId = UUID.randomUUID();
        UUID listingId = UUID.randomUUID();
        UUID quoteId = UUID.randomUUID();

        jdbcTemplate.update("""
        INSERT INTO organization (id, name, budget_paise)
        VALUES (?, ?, ?)
        """, organizationId, "Quote Test Org", 100000L);

        jdbcTemplate.update("""
        INSERT INTO agent (id, organization_id, name, status)
        VALUES (?, ?, ?, ?)
        """, agentId, organizationId, "Quote Test Agent", "ACTIVE");

        jdbcTemplate.update("""
        INSERT INTO merchant
        (id, organization_id, code, name, category)
        VALUES (?, ?, ?, ?, ?)
        """, merchantId, organizationId, "TEST01",
                "Test Merchant", "FLIGHT");

        jdbcTemplate.update("""
        INSERT INTO listing (
            id, merchant_id, category, origin,
            destination, travel_date, price_paise
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """, listingId, merchantId, "FLIGHT", "HYD",
                "DEL", java.sql.Date.valueOf("2027-01-15"), 15000L);

        jdbcTemplate.update("""
        INSERT INTO flight_quote (
            id, listing_id, merchant_id, category,
            origin, destination, travel_date,
            price_paise, expires_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, quoteId, listingId, merchantId, "FLIGHT",
                "HYD", "DEL", java.sql.Date.valueOf("2027-01-15"),
                15000L,
                java.sql.Timestamp.valueOf("2027-12-31 23:59:59"));

        String transactionSql = """
        INSERT INTO payment_transaction (
            id, organization_id, agent_id, quote_id,
            amount_paise, idempotency_key, request_hash,
            provider_reference, decision,
            reservation_status, status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """;

        jdbcTemplate.update(
                transactionSql,
                UUID.randomUUID(), organizationId, agentId, quoteId,
                15000L, "quote-key-001", "hash-001",
                "quote-provider-001", "APPROVED", "HELD", "RESERVED"
        );

        assertThrows(DataIntegrityViolationException.class, () ->
                jdbcTemplate.update(
                        transactionSql,
                        UUID.randomUUID(), organizationId, agentId, quoteId,
                        15000L, "quote-key-002", "hash-002",
                        "quote-provider-002", "APPROVED", "HELD", "RESERVED"
                )
        );
    }


}

