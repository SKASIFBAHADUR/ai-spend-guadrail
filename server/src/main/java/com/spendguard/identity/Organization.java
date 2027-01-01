
package com.spendguard.identity;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.util.UUID;

@Entity
@Table(name = "organization")
public class Organization {

    @Id
    private UUID id;

    private String name;

    private long budgetPaise;

    protected Organization() {
    }

    public Organization(String name, long budgetPaise) {
        this.id = UUID.randomUUID();
        this.name = name;
        this.budgetPaise = budgetPaise;
    }

    public UUID getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public long getBudgetPaise() {
        return budgetPaise;
    }
}
