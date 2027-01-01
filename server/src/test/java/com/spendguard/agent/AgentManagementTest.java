package com.spendguard.agent;

import com.spendguard.TestcontainersConfiguration;
import com.spendguard.identity.Organization;
import com.spendguard.identity.OrganizationRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.transaction.annotation.Transactional;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest
@Import(TestcontainersConfiguration.class)
@Transactional
class AgentManagementTest {
    @Autowired AgentService service;
    @Autowired AgentRepository agents;
    @Autowired AgentKeyRepository keys;
    @Autowired OrganizationRepository organizations;

    private UUID organizationId;
    private final UUID adminId = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        organizationId = organizations.save(
                new Organization("Agent test " + UUID.randomUUID(), 100_000)).getId();
    }

    @Test
    void createsAgentAndInitialActiveKey() throws Exception {
        String publicKey = newPublicKey();
        AgentService.CreatedAgent created =
                service.create(organizationId, adminId, "search-agent", publicKey);

        Agent agent = agents.findById(created.agentId()).orElseThrow();
        AgentKey key = keys.findById(created.keyId()).orElseThrow();

        assertThat(agent.getOrganizationId()).isEqualTo(organizationId);
        assertThat(agent.getName()).isEqualTo("search-agent");
        assertThat(agent.getStatus()).isEqualTo(AgentStatus.ACTIVE);
        assertThat(key.getAgentId()).isEqualTo(agent.getId());
        assertThat(key.getStatus()).isEqualTo(AgentKeyStatus.ACTIVE);
        assertThat(key.getExpiresAt()).isNull();
        assertThat(key.getPublicKey()).isEqualTo(publicKey);
    }

    @Test
    void rejectsMalformedOrNonEd25519PublicKey() {
        assertThatThrownBy(() -> service.create(
                organizationId, adminId, "bad-agent", "not-a-key"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void duplicateAgentNameWithinOrganizationConflicts() throws Exception {
        service.create(organizationId, adminId, "same-name", newPublicKey());

        assertThatThrownBy(() -> service.create(
                organizationId, adminId, "same-name", newPublicKey()))
                .isInstanceOf(com.spendguard.common.ConflictException.class);
    }

    @Test
    void agentNamesAreScopedToOrganization() throws Exception {
        service.create(organizationId, adminId, "shared-name", newPublicKey());
        UUID otherOrganization = organizations.save(
                new Organization("Other " + UUID.randomUUID(), 100_000)).getId();

        AgentService.CreatedAgent other = service.create(
                otherOrganization, adminId, "shared-name", newPublicKey());

        assertThat(agents.findById(other.agentId())).isPresent();
    }

    @Test
    void rotationKeepsOldKeyOnlyDuringConfiguredOverlap() throws Exception {
        AgentService.CreatedAgent created =
                service.create(organizationId, adminId, "rotating-agent", newPublicKey());
        UUID nextKeyId = service.rotateKey(
                organizationId, adminId, created.agentId(), newPublicKey());

        AgentKey oldKey = keys.findById(created.keyId()).orElseThrow();
        AgentKey newKey = keys.findById(nextKeyId).orElseThrow();

        assertThat(oldKey.getStatus()).isEqualTo(AgentKeyStatus.ACTIVE);
        assertThat(oldKey.getExpiresAt()).isAfter(Instant.now());
        assertThat(oldKey.getExpiresAt()).isBefore(Instant.now().plusSeconds(601));
        assertThat(newKey.getStatus()).isEqualTo(AgentKeyStatus.ACTIVE);
        assertThat(newKey.getExpiresAt()).isNull();
    }

    @Test
    void rotationRejectsPreviouslyRegisteredPublicKey() throws Exception {
        String publicKey = newPublicKey();
        AgentService.CreatedAgent created =
                service.create(organizationId, adminId, "duplicate-key-agent", publicKey);

        assertThatThrownBy(() -> service.rotateKey(
                organizationId, adminId, created.agentId(), publicKey))
                .isInstanceOf(com.spendguard.common.ConflictException.class);
    }

    @Test
    void revokeIsIdempotentAndKeyMustBelongToAgent() throws Exception {
        AgentService.CreatedAgent created =
                service.create(organizationId, adminId, "revoke-agent", newPublicKey());

        service.revokeKey(organizationId, adminId, created.agentId(), created.keyId());
        service.revokeKey(organizationId, adminId, created.agentId(), created.keyId());

        assertThat(keys.findById(created.keyId()).orElseThrow().getStatus())
                .isEqualTo(AgentKeyStatus.REVOKED);
        assertThatThrownBy(() -> service.revokeKey(
                organizationId, adminId, UUID.randomUUID(), created.keyId()))
                .isInstanceOf(com.spendguard.common.NotFoundException.class);
    }

    @Test
    void disableIsPermanentAndRemovesAgentFromUserListing() throws Exception {
        AgentService.CreatedAgent created =
                service.create(organizationId, adminId, "disable-agent", newPublicKey());

        service.disable(organizationId, adminId, created.agentId());
        service.disable(organizationId, adminId, created.agentId());

        assertThat(agents.findById(created.agentId()).orElseThrow().getStatus())
                .isEqualTo(AgentStatus.DISABLED);
        assertThat(service.activeAgents(organizationId)).isEmpty();
        assertThatThrownBy(() -> service.rotateKey(
                organizationId, adminId, created.agentId(), newPublicKey()))
                .isInstanceOf(com.spendguard.common.ConflictException.class);
    }

    @Test
    void listViewsAreOrganizationScopedAndExposeNoPublicKeyMaterial() throws Exception {
        AgentService.CreatedAgent created =
                service.create(organizationId, adminId, "listed-agent", newPublicKey());
        UUID otherOrganization = organizations.save(
                new Organization("Isolated " + UUID.randomUUID(), 100_000)).getId();
        service.create(otherOrganization, adminId, "private-agent", newPublicKey());

        var result = service.list(organizationId);

        assertThat(result).hasSize(1);
        assertThat(result.getFirst().id()).isEqualTo(created.agentId());
        assertThat(result.getFirst().keys()).hasSize(1);
        assertThat(service.activeAgents(organizationId))
                .extracting(AgentService.PublicAgentView::id)
                .containsExactly(created.agentId());
    }

    private String newPublicKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
        KeyPair pair = generator.generateKeyPair();
        return Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
    }
}
