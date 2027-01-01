package com.spendguard.audit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditService {
    public record VerifyResult(boolean valid, long eventsChecked, Long brokenAtSeq) {}
    public record Event(long seq, UUID organizationId, String eventType, String actorType,
                        UUID actorId, UUID entityId, String payload,
                        String prevHash, String hash, Instant createdAt) {}
    private record Head(long seq, String hash) {}

    private final JdbcTemplate jdbc;
    private final Clock clock;

    AuditService(JdbcTemplate jdbc, Clock clock) {
        this.jdbc = jdbc;
        this.clock = clock;
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void append(UUID org, String type, String actorType,
                       UUID actorId, UUID entityId, String payload) {
        Head head = head(" FOR UPDATE");
        long seq = head.seq() + 1;
        Instant at = clock.instant().truncatedTo(ChronoUnit.MICROS);
        Event e = new Event(seq, org, type, actorType, actorId, entityId,
                payload, head.hash(), null, at);
        String hash = hash(e);
        jdbc.update("""
            INSERT INTO audit_event (seq, organization_id, event_type, actor_type,
              actor_id, entity_id, payload, prev_hash, hash, created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?)
            """, seq, org, type, actorType, actorId, entityId, payload,
                head.hash(), hash, at.atOffset(ZoneOffset.UTC));
        jdbc.update("UPDATE audit_chain_head SET last_seq = ?, last_hash = ? WHERE id = 1",
                seq, hash);
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public VerifyResult verifyChain() {
        long seq = 0;
        String previous = "0".repeat(64);
        for (Event e : read("SELECT * FROM audit_event ORDER BY seq")) {
            if (e.seq() != seq + 1 || !e.prevHash().equals(previous)
                    || !e.hash().equals(hash(e))) {
                return new VerifyResult(false, seq, e.seq());
            }
            seq = e.seq();
            previous = e.hash();
        }
        Head head = head("");
        boolean ok = head.seq() == seq && head.hash().equals(previous);
        return new VerifyResult(ok, seq, ok ? null : seq + 1);
    }

    @Transactional(readOnly = true)
    public List<Event> latest(UUID organizationId) {
        return jdbc.query("""
                SELECT * FROM audit_event
                WHERE organization_id = ?
                ORDER BY seq DESC
                LIMIT 100
                """, (rs, i) -> mapEvent(rs), organizationId);
    }

    private Head head(String lock) {
        return jdbc.queryForObject(
                "SELECT last_seq, last_hash FROM audit_chain_head WHERE id = 1" + lock,
                (rs, i) -> new Head(rs.getLong(1), rs.getString(2)));
    }

    private List<Event> read(String sql) {
        return jdbc.query(sql, (rs, i) -> mapEvent(rs));
    }

    private Event mapEvent(java.sql.ResultSet rs) throws java.sql.SQLException {
        return new Event(
                rs.getLong("seq"),
                rs.getObject("organization_id", UUID.class),
                rs.getString("event_type"),
                rs.getString("actor_type"),
                rs.getObject("actor_id", UUID.class),
                rs.getObject("entity_id", UUID.class),
                rs.getString("payload"),
                rs.getString("prev_hash"),
                rs.getString("hash"),
                rs.getObject("created_at", OffsetDateTime.class).toInstant());
    }

    // Length prefixes make field boundaries unambiguous.
    private String hash(Event e) {
        StringBuilder text = new StringBuilder();
        for (Object field : new Object[] {e.prevHash(), e.seq(), e.organizationId(),
                e.eventType(), e.actorType(), e.actorId(), e.entityId(),
                e.payload(), e.createdAt()}) {
            String value = field == null ? null : field.toString();
            text.append(value == null ? "-1:" : value.length() + ":" + value);
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(text.toString().getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }
}