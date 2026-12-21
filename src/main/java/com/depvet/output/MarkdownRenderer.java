package com.depvet.output;

import com.depvet.model.BatchReport;
import com.depvet.model.BatchReport.BatchItem;
import com.depvet.model.BatchReport.SkippedEntry;
import com.depvet.model.DecisionRecord;
import com.depvet.model.DecisionRecord.Finding;
import com.depvet.model.DecisionRecord.FindingStatus;
import com.depvet.model.EvidenceSnapshot.Coverage;

/**
 * Renders {@link DecisionRecord} and {@link BatchReport} objects into clean GitHub-flavored Markdown
 * suitable for pasting directly into pull requests, security reviews, or architecture RFCs.
 *
 * <p>All untrusted upstream text is escaped via {@link TerminalSanitizer#sanitizeForMarkdown(String)}
 * so third-party package descriptions or advisory titles cannot break Markdown tables or inject HTML.
 */
public final class MarkdownRenderer {

    /** Utility class; prevent instantiation. */
    private MarkdownRenderer() {}

    /**
     * Renders a single {@link DecisionRecord} as an RFC/PR-ready Markdown document.
     *
     * @param record decision record to render
     * @return sanitized Markdown string
     */
    public static String render(DecisionRecord record) {
        StringBuilder sb = new StringBuilder();
        String target = TerminalSanitizer.sanitizeForMarkdown(record.target().canonicalId());

        sb.append("## DepVet Pre-Adoption Decision Record\n\n");
        sb.append("| Field | Value |\n");
        sb.append("| :--- | :--- |\n");
        sb.append("| **Target** | `").append(target).append("` |\n");
        sb.append("| **Verdict** | **").append(record.verdict()).append("** |\n");
        sb.append("| **Policy** | `").append(TerminalSanitizer.sanitizeForMarkdown(record.policyVersion())).append("` |\n");
        sb.append("| **Tool / Schema** | `").append(record.toolVersion()).append("` (schema `").append(record.schemaVersion()).append("`) |\n");
        sb.append("| **Snapshot Collected** | `").append(record.snapshotCollectedAt()).append("` |\n");
        sb.append("| **Evaluated At** | `").append(record.evaluatedAt()).append("` |\n");
        sb.append("| **Snapshot SHA-256** | `").append(record.snapshotSha256()).append("` |\n\n");

        Coverage cov = record.coverage();
        if (cov != null) {
            sb.append("### Upstream Coverage\n\n");
            sb.append("| Dimension | Available | Notes |\n");
            sb.append("| :--- | :--- | :--- |\n");
            sb.append("| Package Indexed | ").append(cov.packageIndexed() ? "YES" : "NO").append(" | |\n");
            sb.append("| Transitive Graph | ").append(cov.transitiveGraphAvailable() ? "YES" : "NO").append(" | ")
                    .append(TerminalSanitizer.sanitizeForMarkdown(cov.transitiveGraphNote())).append(" |\n");
            sb.append("| Source Repo Linked | ").append(cov.repoLinked() ? "YES" : "NO").append(" | |\n");
            sb.append("| OpenSSF Scorecard | ").append(cov.scorecardAvailable() ? "YES" : "NO").append(" | |\n\n");
        }

        sb.append("### Findings (").append(record.findings().size()).append(")\n\n");
        sb.append("| Status | Scope | Rule | Subject | Details |\n");
        sb.append("| :--- | :--- | :--- | :--- | :--- |\n");
        for (Finding f : record.findings()) {
            sb.append("| **").append(f.status()).append("** | ")
                    .append(f.scope()).append(" | `")
                    .append(TerminalSanitizer.sanitizeForMarkdown(f.ruleId())).append("` | `")
                    .append(TerminalSanitizer.sanitizeForMarkdown(f.subject())).append("` | ")
                    .append(TerminalSanitizer.sanitizeForMarkdown(f.message())).append(" |\n");
        }

        sb.append("\n> *Disclaimer:* ").append(record.legalDisclaimer()).append('\n');
        return sb.toString();
    }

    /**
     * Renders a {@link BatchReport} ({@code compare} or {@code scan}) as a Markdown comparison table
     * ready to drop into a PR comment or engineering design doc.
     *
     * @param report multi-target batch report to render
     * @return sanitized Markdown string
     */
    public static String renderBatch(BatchReport report) {
        StringBuilder sb = new StringBuilder();
        String heading = report.mode() == BatchReport.Mode.COMPARE
                ? "## DepVet Candidate Comparison"
                : "## DepVet Read-Only Manifest Scan";

        sb.append(heading).append("\n\n");
        if (report.manifestSource() != null) {
            sb.append("- **Manifest:** `").append(TerminalSanitizer.sanitizeForMarkdown(report.manifestSource())).append("`\n");
        }
        sb.append("- **Policy:** `").append(TerminalSanitizer.sanitizeForMarkdown(report.policyVersion())).append("`\n");
        sb.append("- **Tool Version:** `").append(report.toolVersion()).append("`\n");
        sb.append("- **Evaluated At:** `").append(report.evaluatedAt()).append("`\n");
        sb.append(String.format("- **Summary:** %d total | %d PASS | %d WARN | %d FAIL | %d ERROR | %d SKIPPED%n%n",
                report.summary().total(),
                report.summary().passed(),
                report.summary().warned(),
                report.summary().failed(),
                report.summary().errored(),
                report.summary().skipped()));

        sb.append("| Target | Verdict | Fails | Warns | Waived | Unknowns | Snapshot SHA-256 / Error |\n");
        sb.append("| :--- | :--- | :---: | :---: | :---: | :---: | :--- |\n");

        for (BatchItem item : report.items()) {
            String target = TerminalSanitizer.sanitizeForMarkdown(item.target());
            if (item.isError()) {
                sb.append("| `").append(target).append("` | **ERROR** | - | - | - | - | ")
                        .append(TerminalSanitizer.sanitizeForMarkdown(item.error())).append(" |\n");
                continue;
            }
            DecisionRecord rec = item.decision();
            long fails = rec.findings().stream().filter(f -> f.status() == FindingStatus.FAIL).count();
            long warns = rec.findings().stream().filter(f -> f.status() == FindingStatus.WARN).count();
            long waived = rec.findings().stream().filter(f -> f.status() == FindingStatus.WAIVED).count();
            long unknowns = rec.findings().stream().filter(f -> f.status() == FindingStatus.UNKNOWN).count();
            String shortSha = rec.snapshotSha256().length() >= 12 ? rec.snapshotSha256().substring(0, 12) : rec.snapshotSha256();
            sb.append(String.format("| `%s` | **%s** | %d | %d | %d | %d | `%s` |%n",
                    target, rec.verdict(), fails, warns, waived, unknowns, shortSha));
        }

        if (!report.skipped().isEmpty()) {
            sb.append("\n### Skipped Manifest Entries\n\n");
            sb.append("| Coordinate | Reason |\n");
            sb.append("| :--- | :--- |\n");
            for (SkippedEntry s : report.skipped()) {
                sb.append("| `").append(TerminalSanitizer.sanitizeForMarkdown(s.coordinate())).append("` | ")
                        .append(TerminalSanitizer.sanitizeForMarkdown(s.reason())).append(" |\n");
            }
        }

        sb.append("\n> *Disclaimer:* ").append(report.legalDisclaimer()).append('\n');
        return sb.toString();
    }
}
