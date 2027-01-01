package com.spendguard.agent;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "agent", uniqueConstraints =
        @UniqueConstraint(name = "agent_organization_id_name_key",
                columnNames = {"organization_id", "name"}))
public class Agent {
    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(nullable = false, length = 100)
    private String name;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 10)
    private AgentStatus status;

    @Column(name = "created_at", insertable = false, updatable = false)
    private Instant createdAt;

    protected Agent() {}

    public Agent(UUID organizationId, String name) {
        this.id = UUID.randomUUID();
        this.organizationId = organizationId;
        this.name = name;
        this.status = AgentStatus.ACTIVE;
    }

    public UUID getId() { return id; }
    public UUID getOrganizationId() { return organizationId; }
    public String getName() { return name; }
    public AgentStatus getStatus() { return status; }
    public Instant getCreatedAt() { return createdAt; }

    public void disable() {
        this.status = AgentStatus.DISABLED;
    }
}
