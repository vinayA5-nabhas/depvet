package com.depvet.cache;

import com.depvet.model.EvidenceSnapshot;
import com.depvet.model.PackageRef;
import com.depvet.output.JsonSupport;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Optional;

/**
 * Lightweight, zero-dependency local disk cache for {@link EvidenceSnapshot} JSON files.
 *
 * <p><strong>How caching works:</strong>
 * <ul>
 *   <li>Each target package coordinate ({@code ecosystem:name@version}) is hashed with SHA-256 to
 *       produce a safe, OS-independent filename ({@code <sha256>.json}) inside the cache directory.</li>
 *   <li>Freshness is checked against the snapshot's own {@code collectedAt} UTC timestamp and the
 *       configured {@link Duration} TTL (default 6 hours).</li>
 *   <li>Corrupted files or snapshots with an older {@code schemaVersion} are treated safely as
 *       cache misses so callers automatically refresh from {@code deps.dev}.</li>
 *   <li>Cache writes use a temporary file + replace move to avoid truncated JSON.</li>
 * </ul>
 */
public class SnapshotCache {

    /** Default TTL (6 hours) balancing API politeness with fresh vulnerability data. */
    public static final Duration DEFAULT_TTL = Duration.ofHours(6);

    private final Path cacheDir;
    private final Duration ttl;
    private final Clock clock;

    /**
     * Creates a disk cache backed by {@code cacheDir} with a fixed TTL and clock.
     *
     * @param cacheDir directory where cached snapshot JSON files are stored
     * @param ttl      maximum allowed age of a cached snapshot ({@code <= 0} disables cache hits)
     * @param clock    clock used to evaluate snapshot freshness in UTC
     */
    public SnapshotCache(Path cacheDir, Duration ttl, Clock clock) {
        this.cacheDir = Objects.requireNonNull(cacheDir, "cacheDir must not be null");
        this.ttl = Objects.requireNonNull(ttl, "ttl must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    /**
     * Returns the default per-user cache directory ({@code ~/.depvet/cache}).
     *
     * @return default cache directory path
     */
    public static Path defaultCacheDir() {
        String home = System.getProperty("user.home", ".");
        return Path.of(home, ".depvet", "cache");
    }

    /**
     * Looks up a fresh cached {@link EvidenceSnapshot} for {@code target}.
     *
     * @param target exact package coordinate to look up
     * @return cached snapshot if present, valid, schema-compatible, and within TTL; otherwise empty
     */
    public Optional<EvidenceSnapshot> get(PackageRef target) {
        Objects.requireNonNull(target, "target must not be null");

        if (ttl.isZero() || ttl.isNegative()) {
            return Optional.empty();
        }

        Path entryFile = cacheFileFor(target);
        if (!Files.isRegularFile(entryFile)) {
            return Optional.empty();
        }

        try {
            EvidenceSnapshot snapshot = JsonSupport.prettyMapper()
                    .readValue(entryFile.toFile(), EvidenceSnapshot.class);

            // Step 1: Reject incomplete or outdated-schema cache entries so live fetch refreshes them.
            if (snapshot == null
                    || snapshot.collectedAt() == null
                    || !EvidenceSnapshot.CURRENT_SCHEMA_VERSION.equals(snapshot.schemaVersion())) {
                return Optional.empty();
            }

            // Step 2: Enforce TTL against collectedAt UTC timestamp (also guard against future skew).
            Instant now = Instant.now(clock);
            Duration age = Duration.between(snapshot.collectedAt(), now);
            if (age.isNegative() || age.compareTo(ttl) > 0) {
                return Optional.empty();
            }

            return Optional.of(snapshot);
        } catch (IOException e) {
            // Corrupt or unreadable cache files never crash a run—treat as a normal cache miss.
            return Optional.empty();
        }
    }

    /**
     * Persists an {@link EvidenceSnapshot} into the local cache directory.
     *
     * @param snapshot freshly collected evidence snapshot to store
     * @throws IOException if the cache directory cannot be created or written
     */
    public void put(EvidenceSnapshot snapshot) throws IOException {
        Objects.requireNonNull(snapshot, "snapshot must not be null");
        if (ttl.isZero() || ttl.isNegative()) {
            return;
        }

        Files.createDirectories(cacheDir);
        Path targetFile = cacheFileFor(snapshot.target());
        Path tempFile = cacheDir.resolve(targetFile.getFileName() + ".tmp");

        // Write to a sibling temp file first, then replace the target file cleanly.
        JsonSupport.prettyMapper().writeValue(tempFile.toFile(), snapshot);
        Files.move(tempFile, targetFile, StandardCopyOption.REPLACE_EXISTING);
    }

    /**
     * Computes the deterministic cache file path for a {@link PackageRef}.
     *
     * @param target exact package coordinate
     * @return path inside {@code cacheDir} named {@code <sha256>.json}
     */
    public Path cacheFileFor(PackageRef target) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(target.canonicalId().getBytes(StandardCharsets.UTF_8));
            String fileName = HexFormat.of().formatHex(hash) + ".json";
            return cacheDir.resolve(fileName);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable in JVM", e);
        }
    }
}
