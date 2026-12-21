package com.depvet.output;

import com.depvet.model.BatchReport;
import com.depvet.model.BatchReport.BatchItem;
import com.depvet.model.BatchReport.SkippedEntry;
import com.depvet.model.DecisionRecord;
import com.depvet.model.DecisionRecord.Finding;
import com.depvet.model.DecisionRecord.FindingStatus;
import com.depvet.model.EvidenceSnapshot.Coverage;

/**
 * Generates standalone, zero-dependency HTML5 reports for {@link DecisionRecord} and {@link BatchReport}.
 *
 * <p>Uses clean, high-contrast minimal inline CSS so reports open offline in any browser and can be
 * shared directly with security reviewers, legal teams, or archived as CI artifacts. Every untrusted
 * upstream value passes through {@link TerminalSanitizer#sanitizeForHtml(String)} to prevent XSS.
 */
public final class HtmlRenderer {

    /** Embedded minimal high-contrast stylesheet (zero external CDN or font requests). */
    private static final String BASE_CSS = """
            :root { --bg:#ffffff; --fg:#111111; --muted:#555555; --border:#d8d8d8; --panel:#f7f7f7; }
            * { box-sizing:border-box; }
            body { margin:0; padding:32px; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--fg); line-height:1.5; }
            .wrap { max-width:1080px; margin:0 auto; }
            header { border-bottom:2px solid var(--fg); padding-bottom:16px; margin-bottom:24px; display:flex; justify-content:space-between; align-items:flex-end; gap:16px; flex-wrap:wrap; }
            h1 { margin:0; font-size:1.5rem; letter-spacing:-0.02em; }
            h2 { margin:28px 0 12px; font-size:1.05rem; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); }
            .meta { display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:12px; background:var(--panel); border:1px solid var(--border); padding:16px; margin-bottom:24px; }
            .meta div strong { display:block; font-size:0.72rem; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); }
            .meta code, td code { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:0.86rem; word-break:break-all; }
            .badge { display:inline-block; padding:3px 10px; font-weight:700; font-size:0.78rem; letter-spacing:0.05em; border:1px solid var(--fg); }
            .badge-PASS { background:#e8f5e9; color:#1b5e20; border-color:#1b5e20; }
            .badge-WARN { background:#fff8e1; color:#8d6e00; border-color:#8d6e00; }
            .badge-FAIL, .badge-ERROR { background:#ffebee; color:#b71c1c; border-color:#b71c1c; }
            .badge-UNKNOWN { background:#eceff1; color:#37474f; border-color:#37474f; }
            .badge-WAIVED { background:#e3f2fd; color:#0d47a1; border-color:#0d47a1; }
            table { width:100%; border-collapse:collapse; margin-bottom:20px; font-size:0.9rem; }
            th, td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); vertical-align:top; }
            th { background:var(--panel); font-size:0.76rem; text-transform:uppercase; letter-spacing:0.05em; color:var(--muted); }
            footer { margin-top:28px; padding-top:14px; border-top:1px solid var(--border); font-size:0.82rem; color:var(--muted); }
            """;

    /** Utility class; prevent instantiation. */
    private HtmlRenderer() {}

    /**
     * Renders a single {@link DecisionRecord} as a standalone HTML5 document.
     *
     * @param record decision record to render
     * @return complete XSS-safe HTML5 string
     */
    public static String render(DecisionRecord record) {
        String target = TerminalSanitizer.sanitizeForHtml(record.target().canonicalId());
        String verdict = record.verdict().name();

        StringBuilder sb = new StringBuilder();
        appendDocumentStart(sb, "DepVet Report - " + target);

        sb.append("<header><div><h1>DepVet Decision Record</h1><div><code>").append(target)
                .append("</code></div></div><span class=\"badge badge-").append(verdict).append("\">")
                .append(verdict).append("</span></header>\n");

        sb.append("<section class=\"meta\">\n");
        appendMeta(sb, "Policy", TerminalSanitizer.sanitizeForHtml(record.policyVersion()));
        appendMeta(sb, "Tool / Schema", record.toolVersion() + " (schema " + record.schemaVersion() + ")");
        appendMeta(sb, "Snapshot Collected", String.valueOf(record.snapshotCollectedAt()));
        appendMeta(sb, "Evaluated At", String.valueOf(record.evaluatedAt()));
        appendMeta(sb, "Snapshot SHA-256", record.snapshotSha256());
        sb.append("</section>\n");

        Coverage cov = record.coverage();
        if (cov != null) {
            sb.append("<h2>Upstream Coverage</h2>\n");
            sb.append("<table><thead><tr><th>Dimension</th><th>Available</th><th>Notes</th></tr></thead><tbody>\n");
            appendCoverageRow(sb, "Package Indexed", cov.packageIndexed(), "");
            appendCoverageRow(sb, "Transitive Graph", cov.transitiveGraphAvailable(),
                    TerminalSanitizer.sanitizeForHtml(cov.transitiveGraphNote()));
            appendCoverageRow(sb, "Source Repo Linked", cov.repoLinked(), "");
            appendCoverageRow(sb, "OpenSSF Scorecard", cov.scorecardAvailable(), "");
            sb.append("</tbody></table>\n");
        }

        sb.append("<h2>Findings (").append(record.findings().size()).append(")</h2>\n");
        sb.append("<table><thead><tr><th>Status</th><th>Scope</th><th>Rule</th><th>Subject</th><th>Details</th></tr></thead><tbody>\n");
        for (Finding f : record.findings()) {
            String status = f.status().name();
            sb.append("<tr><td><span class=\"badge badge-").append(status).append("\">").append(status)
                    .append("</span></td><td>").append(f.scope()).append("</td><td><code>")
                    .append(TerminalSanitizer.sanitizeForHtml(f.ruleId())).append("</code></td><td><code>")
                    .append(TerminalSanitizer.sanitizeForHtml(f.subject())).append("</code></td><td>")
                    .append(TerminalSanitizer.sanitizeForHtml(f.message())).append("</td></tr>\n");
        }
        sb.append("</tbody></table>\n");

        appendDocumentEnd(sb, record.legalDisclaimer());
        return sb.toString();
    }

    /**
     * Renders a multi-target {@link BatchReport} ({@code compare} or {@code scan}) as a standalone HTML5 document.
     *
     * @param report multi-target batch report to render
     * @return complete XSS-safe HTML5 string
     */
    public static String renderBatch(BatchReport report) {
        String title = report.mode() == BatchReport.Mode.COMPARE
                ? "DepVet Candidate Comparison"
                : "DepVet Read-Only Manifest Scan";

        StringBuilder sb = new StringBuilder();
        appendDocumentStart(sb, title);

        sb.append("<header><div><h1>").append(title).append("</h1>");
        if (report.manifestSource() != null) {
            sb.append("<div>Manifest: <code>")
                    .append(TerminalSanitizer.sanitizeForHtml(report.manifestSource()))
                    .append("</code></div>");
        }
        sb.append("</div></header>\n");

        sb.append("<section class=\"meta\">\n");
        appendMeta(sb, "Policy", TerminalSanitizer.sanitizeForHtml(report.policyVersion()));
        appendMeta(sb, "Tool Version", report.toolVersion());
        appendMeta(sb, "Evaluated At", String.valueOf(report.evaluatedAt()));
        appendMeta(sb, "Summary", String.format("Total %d | PASS %d | WARN %d | FAIL %d | ERROR %d | SKIPPED %d",
                report.summary().total(), report.summary().passed(), report.summary().warned(),
                report.summary().failed(), report.summary().errored(), report.summary().skipped()));
        sb.append("</section>\n");

        sb.append("<h2>Target Results</h2>\n");
        sb.append("<table><thead><tr><th>Target</th><th>Verdict</th><th>Fails</th><th>Warns</th><th>Waived</th><th>Unknowns</th><th>Snapshot SHA-256 / Error</th></tr></thead><tbody>\n");
        for (BatchItem item : report.items()) {
            String target = TerminalSanitizer.sanitizeForHtml(item.target());
            if (item.isError()) {
                sb.append("<tr><td><code>").append(target)
                        .append("</code></td><td><span class=\"badge badge-ERROR\">ERROR</span></td>")
                        .append("<td>-</td><td>-</td><td>-</td><td>-</td><td>")
                        .append(TerminalSanitizer.sanitizeForHtml(item.error())).append("</td></tr>\n");
                continue;
            }
            DecisionRecord rec = item.decision();
            String verdict = rec.verdict().name();
            long fails = countStatus(rec, FindingStatus.FAIL);
            long warns = countStatus(rec, FindingStatus.WARN);
            long waived = countStatus(rec, FindingStatus.WAIVED);
            long unknowns = countStatus(rec, FindingStatus.UNKNOWN);
            String shortSha = rec.snapshotSha256().length() >= 12
                    ? rec.snapshotSha256().substring(0, 12) : rec.snapshotSha256();

            sb.append("<tr><td><code>").append(target)
                    .append("</code></td><td><span class=\"badge badge-").append(verdict).append("\">")
                    .append(verdict).append("</span></td><td>").append(fails)
                    .append("</td><td>").append(warns).append("</td><td>").append(waived)
                    .append("</td><td>").append(unknowns).append("</td><td><code>").append(shortSha)
                    .append("</code></td></tr>\n");
        }
        sb.append("</tbody></table>\n");

        sb.append("<h2>Notable Findings</h2>\n");
        sb.append("<table><thead><tr><th>Status</th><th>Scope</th><th>Rule</th><th>Subject</th><th>Details</th></tr></thead><tbody>\n");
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
                String status = f.status().name();
                sb.append("<tr><td><span class=\"badge badge-").append(status).append("\">").append(status)
                        .append("</span></td><td>").append(f.scope()).append("</td><td><code>")
                        .append(TerminalSanitizer.sanitizeForHtml(f.ruleId())).append("</code></td><td><code>")
                        .append(TerminalSanitizer.sanitizeForHtml(f.subject())).append("</code></td><td>")
                        .append(TerminalSanitizer.sanitizeForHtml(f.message())).append("</td></tr>\n");
            }
        }
        if (!anyNotable) {
            sb.append("<tr><td colspan=\"5\">None — all evaluated targets passed cleanly.</td></tr>\n");
        }
        sb.append("</tbody></table>\n");

        if (!report.skipped().isEmpty()) {
            sb.append("<h2>Skipped Manifest Entries (").append(report.skipped().size()).append(")</h2>\n");
            sb.append("<table><thead><tr><th>Coordinate</th><th>Reason</th></tr></thead><tbody>\n");
            for (SkippedEntry s : report.skipped()) {
                sb.append("<tr><td><code>").append(TerminalSanitizer.sanitizeForHtml(s.coordinate()))
                        .append("</code></td><td>").append(TerminalSanitizer.sanitizeForHtml(s.reason()))
                        .append("</td></tr>\n");
            }
            sb.append("</tbody></table>\n");
        }

        appendDocumentEnd(sb, report.legalDisclaimer());
        return sb.toString();
    }

    /** Appends the HTML5 preamble and inline stylesheet. */
    private static void appendDocumentStart(StringBuilder sb, String title) {
        sb.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n");
        sb.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n");
        sb.append("<title>").append(title).append("</title>\n<style>\n").append(BASE_CSS).append("</style>\n");
        sb.append("</head>\n<body>\n<main class=\"wrap\">\n");
    }

    /** Appends the legal disclaimer footer and closing HTML tags. */
    private static void appendDocumentEnd(StringBuilder sb, String disclaimer) {
        sb.append("<footer><strong>Disclaimer:</strong> ")
                .append(TerminalSanitizer.sanitizeForHtml(disclaimer))
                .append("</footer>\n</main>\n</body>\n</html>\n");
    }

    /** Appends one metadata card entry inside the header grid. */
    private static void appendMeta(StringBuilder sb, String label, String value) {
        sb.append("<div><strong>").append(label).append("</strong><code>").append(value).append("</code></div>\n");
    }

    /** Appends one coverage table row. */
    private static void appendCoverageRow(StringBuilder sb, String label, boolean available, String note) {
        sb.append("<tr><td>").append(label).append("</td><td>").append(available ? "YES" : "NO")
                .append("</td><td>").append(note).append("</td></tr>\n");
    }

    /** Counts findings matching a specific {@link FindingStatus}. */
    private static long countStatus(DecisionRecord rec, FindingStatus status) {
        return rec.findings().stream().filter(f -> f.status() == status).count();
    }
}
