package com.depvet;

import com.depvet.engine.PolicyEvaluator;
import com.depvet.model.BatchReport;
import com.depvet.model.BatchReport.BatchItem;
import com.depvet.model.BatchReport.Mode;
import com.depvet.model.DecisionRecord;
import com.depvet.model.EvidenceSnapshot;
import com.depvet.model.EvidenceSnapshot.AdvisoryEvidence;
import com.depvet.model.EvidenceSnapshot.Coverage;
import com.depvet.model.EvidenceSnapshot.PackageEvidence;
import com.depvet.model.PackageRef;
import com.depvet.model.PolicyConfig;
import com.depvet.output.HtmlRenderer;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link HtmlRenderer} verifying standalone HTML5 structure and strict XSS escaping.
 */
class HtmlRendererTest {

    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.parse("2026-12-21T12:00:00Z"), ZoneOffset.UTC);

    @Test
    void htmlRendererEscapesUntrustedScriptPayloadsInSingleAndBatchReports() {
        EvidenceSnapshot snapshot = new EvidenceSnapshot(
                "1.0",
                Instant.parse("2026-12-21T11:00:00Z"),
                "deps.dev/v3",
                PackageRef.parse("npm:xss-test@1.0.0"),
                new Coverage(true, true, false, false, null),
                new PackageEvidence(
                        Instant.parse("2026-01-01T00:00:00Z"),
                        false,
                        List.of("MIT"),
                        List.of(new AdvisoryEvidence(
                                "GHSA-xss-1",
                                List.of("CVE-2026-0001"),
                                "<script>alert(\"xss\")</script>",
                                8.5,
                                "https://osv.dev"
                        ))
                ),
                List.of(),
                null
        );

        DecisionRecord record = new PolicyEvaluator().evaluate(snapshot, PolicyConfig.defaults(), FIXED_CLOCK);
        String singleHtml = HtmlRenderer.render(record);

        assertTrue(singleHtml.startsWith("<!DOCTYPE html>"));
        assertFalse(singleHtml.contains("<script>alert"), "Raw <script> tag must never appear unescaped in HTML");
        assertTrue(singleHtml.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));

        BatchReport batch = BatchReport.of(
                Mode.COMPARE, null, "default-1.0", Instant.now(FIXED_CLOCK),
                List.of(new BatchItem(record.target().canonicalId(), record, null)),
                List.of()
        );
        String batchHtml = HtmlRenderer.renderBatch(batch);
        assertTrue(batchHtml.contains("DepVet Candidate Comparison"));
        assertFalse(batchHtml.contains("<script>alert"));
    }
}
