package com.depvet.engine;

/**
 * Thrown when {@link PolicyEvaluator} is asked to evaluate an {@link com.depvet.model.EvidenceSnapshot}
 * whose {@code schemaVersion} does not match the policy's {@code requiredSnapshotSchema}.
 *
 * <p>Failing loudly (CLI exit code {@code 2}) prevents silently guessing or producing invalid
 * verdicts when a newer policy relies on fields absent from an older saved snapshot.
 */
public class SchemaMismatchException extends RuntimeException {

    /**
     * Constructs a schema mismatch exception describing expected vs. actual versions.
     *
     * @param expected schema version required by the policy
     * @param actual   schema version found inside the evidence snapshot
     */
    public SchemaMismatchException(String expected, String actual) {
        super("Snapshot schema mismatch: policy requires '" + expected + "', but snapshot is '" + actual + "'");
    }
}
