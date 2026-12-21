package com.depvet;

import com.depvet.engine.SnapshotHasher;
import com.depvet.model.EvidenceSnapshot;
import com.depvet.model.EvidenceSnapshot.Coverage;
import com.depvet.model.EvidenceSnapshot.PackageEvidence;
import com.depvet.model.PackageRef;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Direct unit tests for {@link SnapshotHasher} verifying SHA-256 format, determinism across
 * distinct object instances, and sensitivity to evidence mutations.
 */
class SnapshotHasherTest {

    @Test
    void sha256IsDeterministicLowercaseHexAndChangesOnAnyEvidenceMutation() {
        Instant ts = Instant.parse("2026-12-21T11:00:00Z");

        EvidenceSnapshot s1 = new EvidenceSnapshot(
                "1.0", ts, "deps.dev/v3",
                PackageRef.parse("npm:lodash@4.17.21"),
                new Coverage(true, true, true, true, null),
                new PackageEvidence(ts, false, List.of("MIT"), List.of()),
                List.of(), null
        );
        EvidenceSnapshot s2 = new EvidenceSnapshot(
                "1.0", ts, "deps.dev/v3",
                PackageRef.parse("npm:lodash@4.17.21"),
                new Coverage(true, true, true, true, null),
                new PackageEvidence(ts, false, List.of("MIT"), List.of()),
                List.of(), null
        );
        EvidenceSnapshot mutated = new EvidenceSnapshot(
                "1.0", ts.plusSeconds(1), "deps.dev/v3",
                PackageRef.parse("npm:lodash@4.17.21"),
                new Coverage(true, true, true, true, null),
                new PackageEvidence(ts, false, List.of("MIT"), List.of()),
                List.of(), null
        );

        String h1 = SnapshotHasher.sha256(s1);
        String h2 = SnapshotHasher.sha256(s2);
        String hMutated = SnapshotHasher.sha256(mutated);

        assertEquals(64, h1.length());
        assertTrue(h1.matches("^[0-9a-f]{64}$"), "Hash must be 64 lowercase hex characters");
        assertEquals(h1, h2, "Identical snapshots must hash identically");
        assertNotEquals(h1, hMutated, "Changing any field must change the SHA-256 digest");
    }
}
