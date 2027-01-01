package com.spendguard.audit;

import com.spendguard.TestcontainersConfiguration;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
@Import(TestcontainersConfiguration.class)
class AuditConcurrencyTest {

    @Autowired
    AuditService audit;

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    PlatformTransactionManager transactionManager;

    @Test
    void concurrentAppendsKeepOneGaplessValidChain() throws Exception {
        UUID organizationId = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO organization (id, name, budget_paise) VALUES (?, 'concurrent', 1)",
                organizationId);
        long before = jdbc.queryForObject(
                "SELECT last_seq FROM audit_chain_head WHERE id = 1", Long.class);

        TransactionTemplate transaction = new TransactionTemplate(transactionManager);
        int writers = 12;
        try (var executor = Executors.newFixedThreadPool(6)) {
            List<java.util.concurrent.Future<?>> futures =
                    java.util.stream.IntStream.range(0, writers)
                            .mapToObj(i -> executor.submit(() -> transaction.executeWithoutResult(
                                    status -> audit.append(organizationId, "CONCURRENT",
                                            "SYSTEM", null, null, "event-" + i))))
                            .toList();
            for (var future : futures) {
                future.get();
            }
        }

        long after = jdbc.queryForObject(
                "SELECT last_seq FROM audit_chain_head WHERE id = 1", Long.class);
        assertThat(after).isEqualTo(before + writers);
        assertThat(jdbc.queryForObject(
                "SELECT COUNT(*) FROM audit_event WHERE organization_id = ?",
                Long.class, organizationId)).isEqualTo((long) writers);
        assertThat(audit.verifyChain().valid()).isTrue();
    }
}