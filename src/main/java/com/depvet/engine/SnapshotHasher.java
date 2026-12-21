package com.depvet.engine;

import com.depvet.model.EvidenceSnapshot;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Computes deterministic SHA-256 fingerprints for {@link EvidenceSnapshot} objects.
 *
 * <p>Before hashing, the snapshot is serialized into canonical compact JSON with alphabetically
 * sorted property names and map keys so identical snapshots always produce the exact same digest.
 */
public final class SnapshotHasher {

    /** Canonical mapper with sorted keys and compact formatting for repeatable hashing. */
    private static final ObjectMapper CANONICAL_MAPPER = JsonMapper.builder()
            .configure(MapperFeature.SORT_PROPERTIES_ALPHABETICALLY, true)
            .configure(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS, true)
            .configure(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS, false)
            .addModule(new JavaTimeModule())
            .build();

    /** Utility class; prevent instantiation. */
    private SnapshotHasher() {}

    /**
     * Computes the lowercase hexadecimal SHA-256 digest of an {@link EvidenceSnapshot}.
     *
     * @param snapshot evidence snapshot to hash
     * @return 64-character lowercase SHA-256 hex digest
     * @throws IllegalStateException if canonical serialization or SHA-256 initialization fails
     */
    public static String sha256(EvidenceSnapshot snapshot) {
        try {
            byte[] canonicalBytes = CANONICAL_MAPPER.writeValueAsString(snapshot).getBytes(StandardCharsets.UTF_8);
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(canonicalBytes));
        } catch (JsonProcessingException | NoSuchAlgorithmException e) {
            throw new IllegalStateException("Failed to hash evidence snapshot", e);
        }
    }
}
