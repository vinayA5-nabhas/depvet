package com.depvet;

import com.depvet.cache.SnapshotCache;
import com.depvet.model.EvidenceSnapshot;
import com.depvet.model.EvidenceSnapshot.Coverage;
import com.depvet.model.EvidenceSnapshot.PackageEvidence;
import com.depvet.model.PackageRef;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link SnapshotCache} verifying hits, TTL expiration, schema mismatch rejection,
 * and resilience against corrupted cache files.
 */
class SnapshotCacheTest {

    @Test
    void returnsHitWithinTtlAndMissAfterExpiry(@TempDir Path tempDir) throws Exception {
        Instant collectedAt = Instant.parse("2026-12-21T10:00:00Z");
        PackageRef ref = PackageRef.parse("npm:@colors/colors@1.5.0");
        EvidenceSnapshot snapshot = new EvidenceSnapshot(
                "1.0", collectedAt, "deps.dev/v3", ref,
                new Coverage(true, true, false, false, null),
                new PackageEvidence(collectedAt, false, List.of("MIT"), List.of()),
                List.of(), null
        );

        SnapshotCache freshCache = new SnapshotCache(
                tempDir, Duration.ofHours(6), Clock.fixed(Instant.parse("2026-12-21T12:00:00Z"), ZoneOffset.UTC));
        freshCache.put(snapshot);

        Optional<EvidenceSnapshot> hit = freshCache.get(ref);
        assertTrue(hit.isPresent());
        assertEquals(ref.canonicalId(), hit.get().target().canonicalId());

        SnapshotCache expiredCache = new SnapshotCache(
                tempDir, Duration.ofHours(6), Clock.fixed(Instant.parse("2026-12-21T17:00:00Z"), ZoneOffset.UTC));
        assertTrue(expiredCache.get(ref).isEmpty());
    }

    @Test
    void ignoresCorruptFileAndOldSchemaSnapshots(@TempDir Path tempDir) throws Exception {
        PackageRef ref = PackageRef.parse("maven:info.picocli:picocli@4.7.7");
        SnapshotCache cache = new SnapshotCache(
                tempDir, Duration.ofHours(6), Clock.fixed(Instant.parse("2026-12-21T12:00:00Z"), ZoneOffset.UTC));

        Files.writeString(cache.cacheFileFor(ref), "{ broken json");
        assertTrue(cache.get(ref).isEmpty());

        EvidenceSnapshot oldSchema = new EvidenceSnapshot(
                "0.9", Instant.parse("2026-12-21T11:30:00Z"), "deps.dev/v3", ref,
                new Coverage(true, true, false, false, null),
                new PackageEvidence(Instant.parse("2026-01-01T00:00:00Z"), false, List.of("Apache-2.0"), List.of()),
                List.of(), null
        );
        cache.put(oldSchema);
        assertTrue(cache.get(ref).isEmpty());
    }
}
