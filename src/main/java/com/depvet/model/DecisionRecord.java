package com.depvet.model;

import java.time.Instant;
import java.util.List;

/**
 * Auditable decision record emitted on every {@code depvet check} or {@code depvet eval} run.
 *
 * <p>Teams can commit this JSON artifact or attach its Markdown rendering to an architecture RFC
 * or pull request so reviewers can trace <em>what was vetted, under which policy and waivers, and
 * against which exact SHA-256 snapshot of upstream evidence</em>.
 *
 * @param schemaVersion       evidence schema version evaluated
 * @param toolVersion         DepVet CLI version that produced this decision
 * @param policyVersion       version label from the applied {@link PolicyConfig}
 * @param evaluatedAt         UTC timestamp when policy evaluation ran
 * @param snapshotCollectedAt UTC timestamp when the underlying evidence snapshot was fetched
 * @param snapshotSha256      deterministic SHA-256 hex digest of the evaluated {@link EvidenceSnapshot}
 * @param target              exact package coordinate evaluated
 * @param verdict             overall computed verdict ({@code PASS}, {@code WARN}, or {@code FAIL})
 * @param coverage            upstream data coverage flags copied from the snapshot
 * @param findings            ordered list of explainable rule results (including {@code WAIVED} findings)
 * @param legalDisclaimer     fixed disclaimer clarifying that license metadata is not legal advice
 */
public record DecisionRecord(
        String schemaVersion,
        String toolVersion,
        String policyVersion,
        Instant evaluatedAt,
        Instant snapshotCollectedAt,
        String snapshotSha256,
        PackageRef target,
        Verdict verdict,
        EvidenceSnapshot.Coverage coverage,
        List<Finding> findings,
        String legalDisclaimer
) {
    /** Current DepVet CLI release string stamped onto every decision record. */
    public static final String TOOL_VERSION = "0.3.0-M3";

    /** Mandatory legal disclaimer included in JSON, terminal, and Markdown outputs. */
    public static final String LEGAL_DISCLAIMER =
            "License metadata is sourced from deps.dev as factual input only and is not legal advice. "
                    + "Confirm license obligations with legal or compliance before adoption.";

    /** Overall decision outcome for a target package. */
    public enum Verdict {
        /** All evaluated policy checks passed (or were covered by active, unexpired waivers). */
        PASS,
        /** Non-blocking warnings or unwaived coverage gaps exist; review recommended. */
        WARN,
        /** One or more unwaived policy blockers failed (including expired waivers). */
        FAIL
    }

    /** Outcome status of an individual policy check. */
    public enum FindingStatus {
        /** Check satisfied policy requirements. */
        PASS,
        /** Check flagged a reviewable risk below the hard-fail threshold. */
        WARN,
        /** Check violated a policy blocker (or an applicable waiver expired). */
        FAIL,
        /** Required upstream data was unavailable (never treated as PASS). */
        UNKNOWN,
        /** Finding matched an active, exact-version waiver; recorded transparently without failing the gate. */
        WAIVED
    }

    /** Identifies which layer of the dependency evaluation produced a finding. */
    public enum Scope {
        /** Check applied directly to the requested package version or its linked repository. */
        DIRECT,
        /** Check applied to a resolved transitive dependency node. */
        TRANSITIVE,
        /** Check reporting an upstream data availability gap. */
        COVERAGE
    }

    /**
     * Single explainable rule evaluation inside a {@link DecisionRecord}.
     *
     * @param ruleId  stable machine-readable rule identifier (e.g., {@code DIRECT_VULNERABILITY}, {@code EXPIRED_WAIVER})
     * @param status  finding status ({@code PASS}, {@code WARN}, {@code FAIL}, {@code UNKNOWN}, {@code WAIVED})
     * @param scope   whether the finding came from the direct package, a transitive dependency, or coverage
     * @param subject package or repository identifier this finding refers to
     * @param message human-readable explanation of why the finding was emitted
     */
    public record Finding(
            String ruleId,
            FindingStatus status,
            Scope scope,
            String subject,
            String message
    ) {}
}
