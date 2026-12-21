package com.depvet;

import com.depvet.engine.PolicyEvaluator;
import com.depvet.model.BatchReport;
import com.depvet.model.BatchReport.BatchItem;
import com.depvet.model.BatchReport.Mode;
import com.depvet.model.BatchReport.SkippedEntry;
import com.depvet.model.DecisionRecord;
import com.depvet.model.EvidenceSnapshot;
import com.depvet.model.EvidenceSnapshot.AdvisoryEvidence;
import com.depvet.model.EvidenceSnapshot.Coverage;
import com.depvet.model.EvidenceSnapshot.PackageEvidence;
import com.depvet.model.PackageRef;
import com.depvet.model.PolicyConfig;
import com.depvet.output.MarkdownRenderer;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Direct unit tests for {@link MarkdownRenderer} covering single decision records,
 * batch compare/scan tables, errors, skipped entries, and Markdown injection escaping.
 */
class MarkdownRendererTest {

    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.parse("2026-12-21T12:00:00Z"), ZoneOffset.UTC);

    @Test
    void rendersSingleDecisionRecordWithEscapedUntrustedTableCells() {
        EvidenceSnapshot snapshot = new EvidenceSnapshot(
                "1.0",
                Instant.parse("2026-12-21T11:00:00Z"),
                "deps.dev/v3",
                PackageRef.parse("npm:md-test@1.0.0"),
                new Coverage(true, false, false, false, "graph | <unavailable>"),
                new PackageEvidence(
                        Instant.parse("2026-01-01T00:00:00Z"),
                        false,
                        List.of("MIT"),
                        List.of(new AdvisoryEvidence(
                                "GHSA-md-1",
                                List.of("CVE-2026-1000"),
                                "Title with | pipe & [link](http://bad) <b>tag</b>",
                                8.2,
                                "https://osv.dev"
                        ))
                ),
                List.of(),
                null
        );

        DecisionRecord record = new PolicyEvaluator().evaluate(snapshot, PolicyConfig.defaults(), FIXED_CLOCK);
        String md = MarkdownRenderer.render(record);

        assertTrue(md.contains("## DepVet Pre-Adoption Decision Record"));
        assertTrue(md.contains("| **Verdict** | **FAIL** |"));
        assertTrue(md.contains("### Upstream Coverage"));
        assertTrue(md.contains("graph \\| &lt;unavailable&gt;"));
        assertTrue(md.contains("Title with \\| pipe & \\[link\\](http://bad) &lt;b&gt;tag&lt;/b&gt;"));
        assertTrue(md.contains("> *Disclaimer:* "));
    }

    @Test
    void rendersBatchScanMarkdownWithErrorsAndSkippedLockfileSection() {
        EvidenceSnapshot clean = new EvidenceSnapshot(
                "1.0",
                Instant.parse("2026-12-21T11:00:00Z"),
                "deps.dev/v3",
                PackageRef.parse("npm:clean-lib@1.0.0"),
                new Coverage(true, true, false, false, null),
                new PackageEvidence(Instant.parse("2026-01-01T00:00:00Z"), false, List.of("MIT"), List.of()),
                List.of(),
                null
        );
        DecisionRecord rec = new PolicyEvaluator().evaluate(clean, PolicyConfig.defaults(), FIXED_CLOCK);

        BatchReport report = BatchReport.of(
                Mode.SCAN,
                "yarn.lock",
                "default-1.0",
                Instant.now(FIXED_CLOCK),
                List.of(
                        new BatchItem("npm:clean-lib@1.0.0", rec, null),
                        new BatchItem("npm:broken@1.0.0", null, "HTTP 500 | upstream error")
                ),
                List.of(new SkippedEntry("yarn.lock", "Unsupported lockfile format 'yarn.lock'"))
        );

        String md = MarkdownRenderer.renderBatch(report);
        assertTrue(md.contains("## DepVet Read-Only Manifest Scan"));
        assertTrue(md.contains("- **Manifest:** `yarn.lock`"));
        assertTrue(md.contains("| `npm:broken@1.0.0` | **ERROR** | - | - | - | - | HTTP 500 \\| upstream error |"));
        assertTrue(md.contains("### Skipped Manifest Entries"));
        assertTrue(md.contains("| `yarn.lock` | Unsupported lockfile format 'yarn.lock' |"));
    }
}
