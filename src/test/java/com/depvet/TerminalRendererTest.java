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
import com.depvet.output.TerminalRenderer;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Direct unit tests for {@link TerminalRenderer} covering single records, batch compare/scan
 * summaries, skipped entries, error rows, and ANSI escape sanitization.
 */
class TerminalRendererTest {

    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.parse("2026-12-21T12:00:00Z"), ZoneOffset.UTC);

    @Test
    void rendersSingleRecordAndSanitizesHostileAnsiSequences() {
        EvidenceSnapshot snapshot = new EvidenceSnapshot(
                "1.0",
                Instant.parse("2026-12-21T11:00:00Z"),
                "deps.dev/v3",
                PackageRef.parse("npm:ansi-pkg@1.0.0"),
                new Coverage(true, true, false, false, null),
                new PackageEvidence(
                        Instant.parse("2026-01-01T00:00:00Z"),
                        false,
                        List.of("MIT"),
                        List.of(new AdvisoryEvidence(
                                "GHSA-ansi-1",
                                List.of("CVE-2026-2000"),
                                "\u001B[31mSPOOFED\u001B[0m summary",
                                9.0,
                                "https://osv.dev"
                        ))
                ),
                List.of(),
                null
        );

        DecisionRecord record = new PolicyEvaluator().evaluate(snapshot, PolicyConfig.defaults(), FIXED_CLOCK);
        String out = TerminalRenderer.render(record);

        assertTrue(out.contains("Target        : npm:ansi-pkg@1.0.0"));
        assertTrue(out.contains("Verdict       : FAIL"));
        assertTrue(out.contains("SPOOFED summary"));
        assertFalse(out.contains("\u001B"), "Raw ANSI escape byte must never reach terminal output");
        assertTrue(out.contains("Disclaimer: "));
    }

    @Test
    void rendersBatchReportWithErrorRowAndSkippedEntries() {
        BatchReport report = BatchReport.of(
                Mode.SCAN,
                "pnpm-lock.yaml",
                "default-1.0",
                Instant.now(FIXED_CLOCK),
                List.of(new BatchItem("npm:err-pkg@1.0.0", null, "\u001B[31mRate limited\u001B[0m")),
                List.of(new SkippedEntry("pnpm-lock.yaml", "Unsupported lockfile format 'pnpm-lock.yaml'"))
        );

        String out = TerminalRenderer.renderBatch(report);
        assertTrue(out.contains("DepVet Read-Only Manifest Scan"));
        assertTrue(out.contains("Manifest     : pnpm-lock.yaml"));
        assertTrue(out.contains("ERROR=1 | SKIPPED=1"));
        assertTrue(out.contains("Rate limited"));
        assertFalse(out.contains("\u001B"));
        assertTrue(out.contains("[SKIPPED] pnpm-lock.yaml"));
    }
}
