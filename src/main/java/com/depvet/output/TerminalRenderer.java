package com.depvet.output;

import com.depvet.model.BatchReport;
import com.depvet.model.BatchReport.BatchItem;
import com.depvet.model.BatchReport.SkippedEntry;
import com.depvet.model.DecisionRecord;
import com.depvet.model.DecisionRecord.Finding;
import com.depvet.model.DecisionRecord.FindingStatus;
import com.depvet.model.DecisionRecord.Scope;
import com.depvet.model.EvidenceSnapshot.Coverage;

/**
 * Formats single {@link DecisionRecord} and multi-target {@link BatchReport} objects for terminal display.
 *
 * <p>Every untrusted upstream string passes through {@link TerminalSanitizer#sanitize(String)}
 * before being appended to the console output.
 */
public final class TerminalRenderer {

    /** Utility class; prevent instantiation. */
    private TerminalRenderer() {}

    /**
     * Renders a single {@link DecisionRecord} as a clean terminal summary.
     *
     * @param record the decision record to format
     * @return sanitized multi-line summary string
     */
    public static String render(DecisionRecord record) {
        StringBuilder sb = new StringBuilder();

        sb.append("===================================================================\n");
        sb.append("DepVet Pre-Adoption Decision Record\n");
        sb.append("===================================================================\n");
        sb.append("Target        : ").append(TerminalSanitizer.sanitize(record.target().canonicalId())).append('\n');
        sb.append("Verdict       : ").append(record.verdict()).append('\n');
        sb.append("Policy        : ").append(TerminalSanitizer.sanitize(record.policyVersion())).append('\n');
        sb.append("Tool / Schema : ").append(record.toolVersion()).append(" (schema ").append(record.schemaVersion()).append(")\n");
        sb.append("Collected At  : ").append(record.snapshotCollectedAt()).append('\n');
        sb.append("Evaluated At  : ").append(record.evaluatedAt()).append('\n');
        sb.append("Snapshot SHA  : ").append(record.snapshotSha256()).append('\n');

        Coverage cov = record.coverage();
        sb.append("\n--- Upstream Coverage ---\n");
        if (cov == null) {
            sb.append("  No coverage metadata recorded.\n");
        } else {
            sb.append("  Package indexed     : ").append(cov.packageIndexed() ? "YES" : "NO").append('\n');
            sb.append("  Transitive graph    : ").append(cov.transitiveGraphAvailable() ? "YES" : "NO");
            if (cov.transitiveGraphNote() != null && !cov.transitiveGraphNote().isBlank()) {
                sb.append(" (").append(TerminalSanitizer.sanitize(cov.transitiveGraphNote())).append(')');
            }
            sb.append('\n');
            sb.append("  Source repo linked  : ").append(cov.repoLinked() ? "YES" : "NO").append('\n');
            sb.append("  OpenSSF Scorecard   : ").append(cov.scorecardAvailable() ? "YES" : "NO").append('\n');
        }

        sb.append("\n--- Findings (").append(record.findings().size()).append(") ---\n");
        for (Finding f : record.findings()) {
            sb.append(String.format("  [%-7s] %-10s %-31s %s%n",
                    f.status(),
                    f.scope(),
                    TerminalSanitizer.sanitize(f.ruleId()),
                    TerminalSanitizer.sanitize(f.subject())));
            sb.append("            ").append(TerminalSanitizer.sanitize(f.message())).append('\n');
        }

        sb.append("\nDisclaimer: ").append(record.legalDisclaimer()).append('\n');
        return sb.toString();
    }

    /**
     * Renders a {@link BatchReport} ({@code compare} or {@code scan}) as a side-by-side summary table
     * followed by non-PASS findings and any skipped manifest entries.
     *
     * @param report the multi-target batch report to format
     * @return sanitized multi-line terminal report
     */
    public static String renderBatch(BatchReport report) {
        StringBuilder sb = new StringBuilder();
        String title = report.mode() == BatchReport.Mode.COMPARE
                ? "DepVet Side-by-Side Candidate Comparison"
                : "DepVet Read-Only Manifest Scan";

        sb.append("================================================================================\n");
        sb.append(title).append('\n');
        sb.append("================================================================================\n");
        if (report.manifestSource() != null) {
            sb.append("Manifest     : ").append(TerminalSanitizer.sanitize(report.manifestSource())).append('\n');
        }
        sb.append("Policy       : ").append(TerminalSanitizer.sanitize(report.policyVersion())).append('\n');
        sb.append("Tool Version : ").append(report.toolVersion()).append('\n');
        sb.append("Evaluated At : ").append(report.evaluatedAt()).append('\n');
        sb.append(String.format("Summary      : total=%d | PASS=%d | WARN=%d | FAIL=%d | ERROR=%d | SKIPPED=%d%n",
                report.summary().total(),
                report.summary().passed(),
                report.summary().warned(),
                report.summary().failed(),
                report.summary().errored(),
                report.summary().skipped()));

        sb.append("\n--- Target Comparison ---\n");
        sb.append(String.format("  %-46s %-7s %-6s %-6s %-7s %-9s%n",
                "TARGET", "VERDICT", "FAILS", "WARNS", "WAIVED", "UNKNOWNS"));
        sb.append("  --------------------------------------------------------------------------------------\n");

        for (BatchItem item : report.items()) {
            String target = TerminalSanitizer.sanitize(item.target());
            if (item.isError()) {
                sb.append(String.format("  %-46s %-7s %s%n", target, "ERROR", TerminalSanitizer.sanitize(item.error())));
                continue;
            }
            DecisionRecord rec = item.decision();
            long fails = countStatus(rec, FindingStatus.FAIL);
            long warns = countStatus(rec, FindingStatus.WARN);
            long waived = countStatus(rec, FindingStatus.WAIVED);
            long unknowns = countStatus(rec, FindingStatus.UNKNOWN);
            sb.append(String.format("  %-46s %-7s %-6d %-6d %-7d %-9d%n",
                    target, rec.verdict(), fails, warns, waived, unknowns));
        }

        // Show notable (non-PASS) findings per target so the user immediately sees why a candidate failed or warned.
        sb.append("\n--- Notable Findings (FAIL / WARN / UNKNOWN / WAIVED) ---\n");
        boolean anyNotable = false;
        for (BatchItem item : report.items()) {
            if (item.isError() || item.decision() == null) {
                continue;
            }
            for (Finding f : item.decision().findings()) {
                if (f.status() == FindingStatus.PASS) {
                    continue;
                }
                anyNotable = true;
                sb.append(String.format("  [%-7s] %-10s %-29s %s -> %s%n",
                        f.status(),
                        f.scope(),
                        TerminalSanitizer.sanitize(f.ruleId()),
                        TerminalSanitizer.sanitize(f.subject()),
                        TerminalSanitizer.sanitize(f.message())));
            }
        }
        if (!anyNotable) {
            sb.append("  None — all evaluated targets passed cleanly.\n");
        }

        // Surface skipped manifest entries transparently so users see unpinned ranges or BOM-managed deps.
        if (!report.skipped().isEmpty()) {
            sb.append("\n--- Skipped Manifest Entries (").append(report.skipped().size()).append(") ---\n");
            for (SkippedEntry s : report.skipped()) {
                sb.append("  [SKIPPED] ").append(TerminalSanitizer.sanitize(s.coordinate()))
                        .append(" — ").append(TerminalSanitizer.sanitize(s.reason())).append('\n');
            }
        }

        sb.append("\nDisclaimer: ").append(report.legalDisclaimer()).append('\n');
        return sb.toString();
    }

    /** Counts findings with a given {@link FindingStatus} inside a {@link DecisionRecord}. */
    private static long countStatus(DecisionRecord rec, FindingStatus status) {
        return rec.findings().stream().filter(f -> f.status() == status).count();
    }
}
