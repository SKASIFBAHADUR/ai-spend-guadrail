package com.spendguard.audit;

import com.spendguard.TestcontainersConfiguration;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest
@Import(TestcontainersConfiguration.class)
class AuditTransactionTest {

    @Autowired
    AuditService audit;

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    PlatformTransactionManager transactionManager;

    @Test
    void failedBusinessTransactionRollsBackAuditEventAndChainHead() {
        UUID organizationId = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO organization (id, name, budget_paise) VALUES (?, 'rollback', 1)",
                organizationId);
        long before = jdbc.queryForObject(
                "SELECT last_seq FROM audit_chain_head WHERE id = 1", Long.class);

        TransactionTemplate transaction = new TransactionTemplate(transactionManager);
        assertThatThrownBy(() -> transaction.executeWithoutResult(status -> {
            audit.append(organizationId, "MUST_ROLL_BACK", "SYSTEM",
                    null, null, "rolled back");
            throw new IllegalStateException("force rollback");
        })).isInstanceOf(IllegalStateException.class)
                .hasMessage("force rollback");

        assertThat(audit.latest(organizationId)).isEmpty();
        assertThat(jdbc.queryForObject(
                "SELECT last_seq FROM audit_chain_head WHERE id = 1", Long.class))
                .isEqualTo(before);
        assertThat(audit.verifyChain().valid()).isTrue();
    }
}