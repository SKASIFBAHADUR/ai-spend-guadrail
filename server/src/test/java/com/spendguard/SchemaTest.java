package com.spendguard;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest
@Import(TestcontainersConfiguration.class)
@Transactional
class SchemaTest {

    @Autowired
    private JdbcTemplate jdbc;

    @Test
    void organizationCannotOverspend() {
        UUID org = UUID.randomUUID();
        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO organization (id, name, budget_paise, spent_paise, reserved_paise)
                VALUES (?, 'org', 10000, 8000, 3000)
                """, org)).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void taskCannotOverspend() {
        UUID org = UUID.randomUUID(), user = UUID.randomUUID();
        jdbc.update("INSERT INTO organization (id, name, budget_paise) VALUES (?, 'task-org', 100000)", org);
        jdbc.update("""
                INSERT INTO app_user (id, organization_id, email, password_hash, role)
                VALUES (?, ?, 'task-owner@example.com', 'hash', 'USER')
                """, user, org);
        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO task (id, organization_id, owner_id, category, operation, origin,
                    destination, travel_date, budget_paise, spent_paise, reserved_paise, status)
                VALUES (?, ?, ?, 'FLIGHT', 'BOOK', 'HYD', 'DEL', DATE '2027-01-15',
                    10000, 8000, 3000, 'OPEN')
                """, UUID.randomUUID(), org, user))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void authorizationCannotOverspend() {
        UUID org = UUID.randomUUID(), user = UUID.randomUUID();
        UUID agent = UUID.randomUUID(), task = UUID.randomUUID();
        jdbc.update("INSERT INTO organization (id, name, budget_paise) VALUES (?, 'auth-org', 100000)", org);
        jdbc.update("""
                INSERT INTO app_user (id, organization_id, email, password_hash, role)
                VALUES (?, ?, 'auth-owner@example.com', 'hash', 'USER')
                """, user, org);
        jdbc.update("INSERT INTO agent (id, organization_id, name, status) VALUES (?, ?, 'auth-agent', 'ACTIVE')",
                agent, org);
        jdbc.update("""
                INSERT INTO task (id, organization_id, owner_id, category, operation, origin,
                    destination, travel_date, budget_paise, status)
                VALUES (?, ?, ?, 'FLIGHT', 'BOOK', 'HYD', 'DEL', DATE '2027-01-15', 50000, 'OPEN')
                """, task, org, user);
        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO spend_authorization (id, organization_id, task_id, agent_id,
                    signed_payload, signature, key_id, max_paise, spent_paise,
                    reserved_paise, max_payments, status, expires_at)
                VALUES (?, ?, ?, ?, 'payload', 'signature', 'key', 10000, 8000,
                    3000, 2, 'ACTIVE', TIMESTAMPTZ '2027-12-31 23:59:59+00')
                """, UUID.randomUUID(), org, task, agent))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void duplicateIdempotencyKeyFailsOnUqAgentKey() {
        UUID org = UUID.randomUUID(), agent = UUID.randomUUID();
        jdbc.update("INSERT INTO organization (id, name, budget_paise) VALUES (?, 'idem-org', 100000)", org);
        jdbc.update("INSERT INTO agent (id, organization_id, name, status) VALUES (?, ?, 'idem-agent', 'ACTIVE')",
                agent, org);
        String sql = """
                INSERT INTO payment_transaction (id, organization_id, agent_id, idempotency_key,
                    request_hash, provider_reference, decision, reservation_status, status)
                VALUES (?, ?, ?, ?, ?, ?, 'APPROVED', 'NONE', 'REJECTED')
                """;
        jdbc.update(sql, UUID.randomUUID(), org, agent, "same-key", "hash-1", "provider-1");
        assertConstraint("uq_agent_key", () -> jdbc.update(sql, UUID.randomUUID(), org, agent,
                "same-key", "hash-2", "provider-2"));
    }

    @Test
    void duplicateActiveAuthorizationFailsOnUqTaskActiveAuth() {
        UUID org = UUID.randomUUID(), user = UUID.randomUUID();
        UUID agent = UUID.randomUUID(), task = UUID.randomUUID();
        jdbc.update("INSERT INTO organization (id, name, budget_paise) VALUES (?, 'auth-index-org', 100000)", org);
        jdbc.update("""
                INSERT INTO app_user (id, organization_id, email, password_hash, role)
                VALUES (?, ?, 'auth-index@example.com', 'hash', 'ADMIN')
                """, user, org);
        jdbc.update("INSERT INTO agent (id, organization_id, name, status) VALUES (?, ?, 'auth-index-agent', 'ACTIVE')",
                agent, org);
        jdbc.update("""
                INSERT INTO task (id, organization_id, owner_id, category, operation, origin,
                    destination, travel_date, budget_paise, status)
                VALUES (?, ?, ?, 'FLIGHT', 'BOOK', 'HYD', 'DEL', DATE '2027-01-15', 50000, 'OPEN')
                """, task, org, user);
        String sql = """
                INSERT INTO spend_authorization (id, organization_id, task_id, agent_id,
                    signed_payload, signature, key_id, max_paise, max_payments, status, expires_at)
                VALUES (?, ?, ?, ?, 'payload', 'signature', 'key', 20000, 2, 'ACTIVE',
                    TIMESTAMPTZ '2027-12-31 23:59:59+00')
                """;
        jdbc.update(sql, UUID.randomUUID(), org, task, agent);
        assertConstraint("uq_task_active_auth",
                () -> jdbc.update(sql, UUID.randomUUID(), org, task, agent));
    }

    @Test
    void twoLiveTransactionsForQuoteFailOnUqQuoteInUse() {
        UUID org = UUID.randomUUID(), agent = UUID.randomUUID(), merchant = UUID.randomUUID();
        UUID listing = UUID.randomUUID(), quote = UUID.randomUUID();
        jdbc.update("INSERT INTO organization (id, name, budget_paise) VALUES (?, 'quote-org', 100000)", org);
        jdbc.update("INSERT INTO agent (id, organization_id, name, status) VALUES (?, ?, 'quote-agent', 'ACTIVE')",
                agent, org);
        jdbc.update("""
                INSERT INTO merchant (id, organization_id, code, name, category)
                VALUES (?, ?, 'TEST01', 'Test Merchant', 'FLIGHT')
                """, merchant, org);
        jdbc.update("""
                INSERT INTO listing (id, merchant_id, category, origin, destination, travel_date, price_paise)
                VALUES (?, ?, 'FLIGHT', 'HYD', 'DEL', DATE '2027-01-15', 15000)
                """, listing, merchant);
        jdbc.update("""
                INSERT INTO flight_quote (id, listing_id, merchant_id, category, origin,
                    destination, travel_date, price_paise, expires_at)
                VALUES (?, ?, ?, 'FLIGHT', 'HYD', 'DEL', DATE '2027-01-15', 15000,
                    TIMESTAMPTZ '2027-12-31 23:59:59+00')
                """, quote, listing, merchant);
        String sql = """
                INSERT INTO payment_transaction (id, organization_id, agent_id, quote_id, amount_paise,
                    idempotency_key, request_hash, provider_reference, decision, reservation_status, status)
                VALUES (?, ?, ?, ?, 15000, ?, ?, ?, 'APPROVED', 'HELD', 'RESERVED')
                """;
        jdbc.update(sql, UUID.randomUUID(), org, agent, quote, "quote-key-1", "hash-1", "provider-q1");
        assertConstraint("uq_quote_in_use", () -> jdbc.update(sql, UUID.randomUUID(), org, agent, quote,
                "quote-key-2", "hash-2", "provider-q2"));
    }

    private void assertConstraint(String expected, org.assertj.core.api.ThrowableAssert.ThrowingCallable action) {
        assertThatThrownBy(action)
                .isInstanceOf(DataIntegrityViolationException.class)
                .satisfies(error -> {
                    Throwable root = error.getCause();
                    while (root != null
                            && !root.getClass().getName().equals("org.postgresql.util.PSQLException")) {
                        root = root.getCause();
                    }
                    assertThat(root).isNotNull();
                    try {
                        Object serverError = root.getClass().getMethod("getServerErrorMessage").invoke(root);
                        String actual = (String) serverError.getClass()
                                .getMethod("getConstraint").invoke(serverError);
                        assertThat(actual).isEqualTo(expected);
                    } catch (ReflectiveOperationException reflectionFailure) {
                        throw new AssertionError("Could not inspect PostgreSQL constraint name",
                                reflectionFailure);
                    }
                });
    }
}