package com.depvet;

import com.depvet.engine.PolicyEvaluator;
import com.depvet.model.BatchReport;
import com.depvet.model.BatchReport.BatchItem;
import com.depvet.model.BatchReport.Mode;
import com.depvet.model.BatchReport.SkippedEntry;
import com.depvet.model.DecisionRecord;
import com.depvet.model.EvidenceSnapshot;
import com.depvet.model.EvidenceSnapshot.Coverage;
import com.depvet.model.EvidenceSnapshot.PackageEvidence;
import com.depvet.model.PackageRef;
import com.depvet.model.PolicyConfig;
import com.depvet.output.JsonSupport;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Direct unit tests for {@link JsonSupport} verifying ISO-8601 date serialization,
 * pretty formatting, and lossless round-tripping of core models.
 */
class JsonSupportTest {

    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.parse("2026-12-21T12:00:00Z"), ZoneOffset.UTC);

    @Test
    void serializesInstantsAsIsoStringsAndRoundTripsSnapshotDecisionAndBatchReport() throws Exception {
        ObjectMapper mapper = JsonSupport.prettyMapper();
        Instant collectedAt = Instant.parse("2026-12-21T11:30:00Z");

        EvidenceSnapshot snapshot = new EvidenceSnapshot(
                "1.0",
                collectedAt,
                "deps.dev/v3",
                PackageRef.parse("maven:info.picocli:picocli@4.7.7"),
                new Coverage(true, true, false, false, null),
                new PackageEvidence(Instant.parse("2025-04-01T00:00:00Z"), false, List.of("Apache-2.0"), List.of()),
                List.of(),
                null
        );

        // Verify pretty-printed ISO-8601 date serialization (never numeric epoch arrays)
        String snapshotJson = mapper.writeValueAsString(snapshot);
        assertTrue(snapshotJson.contains("2026-12-21T11:30:00Z"));
        assertTrue(snapshotJson.contains("\n"));

        // Lossless round-trip of EvidenceSnapshot
        EvidenceSnapshot decodedSnapshot = mapper.readValue(snapshotJson, EvidenceSnapshot.class);
        assertEquals(snapshot, decodedSnapshot);

        // Round-trip DecisionRecord and BatchReport
        DecisionRecord decision = new PolicyEvaluator().evaluate(snapshot, PolicyConfig.defaults(), FIXED_CLOCK);
        String decisionJson = mapper.writeValueAsString(decision);
        assertTrue(decisionJson.contains("2026-12-21T12:00:00Z"));
        assertEquals(decision, mapper.readValue(decisionJson, DecisionRecord.class));

        BatchReport batch = BatchReport.of(
                Mode.SCAN, "pom.xml", "default-1.0", Instant.now(FIXED_CLOCK),
                List.of(new BatchItem(snapshot.target().canonicalId(), decision, null)),
                List.of(new SkippedEntry("yarn.lock", "Unsupported lockfile"))
        );
        String batchJson = mapper.writeValueAsString(batch);
        assertEquals(batch, mapper.readValue(batchJson, BatchReport.class));
    }
}
