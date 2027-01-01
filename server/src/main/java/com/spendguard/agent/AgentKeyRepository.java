package com.spendguard.agent;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AgentKeyRepository extends JpaRepository<AgentKey, UUID> {
    List<AgentKey> findAllByAgentIdOrderByCreatedAtDesc(UUID agentId);
    List<AgentKey> findAllByAgentIdAndStatus(UUID agentId, AgentKeyStatus status);
    Optional<AgentKey> findByIdAndAgentId(UUID id, UUID agentId);
    boolean existsByAgentIdAndPublicKey(UUID agentId, String publicKey);
}
