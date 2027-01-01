package com.spendguard.agent;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AgentRepository extends JpaRepository<Agent, UUID> {
    boolean existsByOrganizationIdAndName(UUID organizationId, String name);
    Optional<Agent> findByIdAndOrganizationId(UUID id, UUID organizationId);
    List<Agent> findAllByOrganizationIdOrderByCreatedAtDesc(UUID organizationId);
    List<Agent> findAllByOrganizationIdAndStatusOrderByNameAsc(
            UUID organizationId, AgentStatus status);

    @Query(value = """
            SELECT * FROM agent
            WHERE id = :id AND organization_id = :organizationId
            FOR NO KEY UPDATE
            """, nativeQuery = true)
    Optional<Agent> lockByIdAndOrganizationId(
            @Param("id") UUID id, @Param("organizationId") UUID organizationId);
}
