package com.depvet.model;

import com.fasterxml.jackson.annotation.JsonIgnore;

import java.time.Instant;
import java.util.List;

/**
 * Structured multi-target report emitted by {@code depvet compare} and {@code depvet scan}.
 *
 * <p>Implements the locked M2 partial-failure rule: batch runs continue evaluating every target,
 * capture per-target {@code error} strings alongside successful {@link DecisionRecord} results,
 * and surface any skipped/unpinned manifest entries transparently.
 *
 * @param mode            report mode ({@code COMPARE} or {@code SCAN})
 * @param manifestSource  source manifest path for {@code SCAN}, or {@code null} for {@code COMPARE}
 * @param toolVersion     DepVet CLI version string
 * @param policyVersion   applied {@link PolicyConfig#policyVersion()}
 * @param evaluatedAt     UTC timestamp when the batch run finished
 * @param summary         aggregate counts of passed, warned, failed, errored, and skipped targets
 * @param items           ordered per-target evaluation outcomes
 * @param skipped         manifest entries skipped because they lacked exact pinned versions
 * @param legalDisclaimer mandatory license disclaimer
 */
public record BatchReport(
        Mode mode,
        String manifestSource,
        String toolVersion,
        String policyVersion,
        Instant evaluatedAt,
        Summary summary,
        List<BatchItem> items,
        List<SkippedEntry> skipped,
        String legalDisclaimer
) {
    /** Identifies whether the batch report came from {@code compare} or {@code scan}. */
    public enum Mode {
        /** Side-by-side comparison of candidate libraries. */
        COMPARE,
        /** Read-only batch scan of a project manifest file. */
        SCAN
    }

    /** Compact constructor ensuring lists are immutable and non-null. */
    public BatchReport {
        items = items == null ? List.of() : List.copyOf(items);
        skipped = skipped == null ? List.of() : List.copyOf(skipped);
    }

    /**
     * Outcome for a single target inside a {@link BatchReport}.
     * Exactly one of {@code decision} or {@code error} is non-null.
     *
     * @param target   raw or canonical package coordinate requested
     * @param decision evaluated {@link DecisionRecord}, or {@code null} when an upstream/input error occurred
     * @param error    error description when evaluation failed at runtime, or {@code null} on normal evaluation
     */
    public record BatchItem(
            String target,
            DecisionRecord decision,
            String error
    ) {
        /**
         * Returns {@code true} if this target encountered a runtime or API error.
         *
         * @return {@code true} when {@code error} is non-null
         */
        @JsonIgnore
        public boolean isError() {
            return error != null;
        }
    }

    /**
     * Manifest entry skipped during read-only {@code scan} because its version was not pinned
     * (for example a Maven BOM-managed dependency or an npm {@code ^} range).
     *
     * @param coordinate ecosystem and package coordinate discovered in the manifest
     * @param reason     human-readable explanation of why it was skipped
     */
    public record SkippedEntry(String coordinate, String reason) {}

    /**
     * Aggregate counts across all evaluated and skipped items in a {@link BatchReport}.
     *
     * @param total   total evaluated targets (excluding skipped)
     * @param passed  targets with {@code PASS} verdict
     * @param warned  targets with {@code WARN} verdict
     * @param failed  targets with {@code FAIL} verdict
     * @param errored targets that hit runtime/API errors
     * @param skipped manifest entries skipped due to unpinned versions
     */
    public record Summary(
            int total,
            int passed,
            int warned,
            int failed,
            int errored,
            int skipped
    ) {}

    /**
     * Factory method that computes {@link Summary} counts automatically from {@code items} and {@code skipped}.
     *
     * @param mode           {@link Mode#COMPARE} or {@link Mode#SCAN}
     * @param manifestSource manifest path for {@code SCAN} (may be null for {@code COMPARE})
     * @param policyVersion  applied policy version label
     * @param evaluatedAt    UTC completion timestamp
     * @param items          per-target results
     * @param skipped        skipped manifest entries
     * @return fully populated {@link BatchReport}
     */
    public static BatchReport of(
            Mode mode,
            String manifestSource,
            String policyVersion,
            Instant evaluatedAt,
            List<BatchItem> items,
            List<SkippedEntry> skipped
    ) {
        int passed = 0;
        int warned = 0;
        int failed = 0;
        int errored = 0;

        for (BatchItem item : items) {
            if (item.isError()) {
                errored++;
            } else if (item.decision() != null) {
                switch (item.decision().verdict()) {
                    case PASS -> passed++;
                    case WARN -> warned++;
                    case FAIL -> failed++;
                }
            }
        }

        Summary summary = new Summary(items.size(), passed, warned, failed, errored, skipped.size());
        return new BatchReport(
                mode,
                manifestSource,
                DecisionRecord.TOOL_VERSION,
                policyVersion,
                evaluatedAt,
                summary,
                items,
                skipped,
                DecisionRecord.LEGAL_DISCLAIMER
        );
    }
}
