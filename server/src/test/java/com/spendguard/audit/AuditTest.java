package com.spendguard.audit;

import com.spendguard.TestcontainersConfiguration;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
@Import(TestcontainersConfiguration.class)
@Transactional
class AuditTest {

    @Autowired
    AuditService audit;

    @Autowired
    JdbcTemplate jdbc;

    UUID org = UUID.randomUUID();

    @BeforeEach
    void twoEvents() {
        jdbc.update(
                "INSERT INTO organization (id, name, budget_paise) VALUES (?, 't', 1)",
                org
        );
        audit.append(org, "A", "SYSTEM", null, null, "first");
        audit.append(org, "B", "SYSTEM", null, null, "second");
    }

    @Test
    void untouchedChainIsValid() {
        assertThat(audit.verifyChain().valid()).isTrue();
    }

    @Test
    void editedRowIsDetected() {
        jdbc.update("UPDATE audit_event SET payload = 'changed' WHERE seq = 1");
        assertThat(audit.verifyChain().brokenAtSeq()).isEqualTo(1L);
    }

    @Test
    void deletingLastRowIsDetected() {
        Long lastSeq = jdbc.queryForObject(
                "SELECT MAX(seq) FROM audit_event WHERE organization_id = ?",
                Long.class, org);
        jdbc.update("DELETE FROM audit_event WHERE seq = ?", lastSeq);

        AuditService.VerifyResult result = audit.verifyChain();
        assertThat(result.valid()).isFalse();
        assertThat(result.eventsChecked()).isEqualTo(lastSeq - 1);
        assertThat(result.brokenAtSeq()).isEqualTo(lastSeq);
    }

    @Test
    void latestEventsAreScopedToTheRequestedOrganization() {
        UUID otherOrg = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO organization (id, name, budget_paise) VALUES (?, 'other', 1)",
                otherOrg);
        audit.append(otherOrg, "OTHER_ORG_EVENT", "SYSTEM", null, null, "private");
        assertThat(audit.latest(org))
                .extracting(AuditService.Event::organizationId)
                .containsOnly(org);
        assertThat(audit.latest(otherOrg))
                .extracting(AuditService.Event::eventType)
                .containsExactly("OTHER_ORG_EVENT");
    }
}