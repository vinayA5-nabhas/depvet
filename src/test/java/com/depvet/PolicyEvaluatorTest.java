package com.depvet;

import com.depvet.engine.PolicyEvaluator;
import com.depvet.engine.SchemaMismatchException;
import com.depvet.engine.SnapshotHasher;
import com.depvet.model.DecisionRecord;
import com.depvet.model.DecisionRecord.FindingStatus;
import com.depvet.model.DecisionRecord.Verdict;
import com.depvet.model.EvidenceSnapshot;
import com.depvet.model.EvidenceSnapshot.AdvisoryEvidence;
import com.depvet.model.EvidenceSnapshot.Coverage;
import com.depvet.model.EvidenceSnapshot.PackageEvidence;
import com.depvet.model.EvidenceSnapshot.ProjectEvidence;
import com.depvet.model.EvidenceSnapshot.TransitivePackageEvidence;
import com.depvet.model.PackageRef;
import com.depvet.model.PolicyConfig;
import com.depvet.model.WaiverConfig;
import com.depvet.model.WaiverConfig.WaiverEntry;
import com.depvet.output.TerminalSanitizer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Pure offline unit tests covering all M1 policy rules and M2 exact-version expiring waiver rules.
 */
class PolicyEvaluatorTest {

    // Fixed UTC date = 2026-12-21 for deterministic waiver expiration checks.
    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.parse("2026-12-21T12:00:00Z"), ZoneOffset.UTC);
    private final PolicyEvaluator evaluator = new PolicyEvaluator();

    @Test
    void packageRefParsesMavenAndScopedNpmAndRejectsMissingVersion() {
        PackageRef maven = PackageRef.parse("maven:org.apache.logging.log4j:log4j-core@2.14.1");
        assertEquals("maven", maven.system());
        assertEquals("org.apache.logging.log4j:log4j-core", maven.name());
        assertEquals("2.14.1", maven.version());

        PackageRef npm = PackageRef.parse("npm:@colors/colors@1.5.0");
        assertEquals("npm", npm.system());
        assertEquals("@colors/colors", npm.name());
        assertEquals("1.5.0", npm.version());

        assertThrows(IllegalArgumentException.class, () -> PackageRef.parse("npm:@colors/colors"));
        assertThrows(IllegalArgumentException.class, () -> PackageRef.parse("unknown:foo@1.0"));
    }

    @Test
    void missingLicenseIsFindingNeverUnknown() {
        EvidenceSnapshot snapshot = new EvidenceSnapshot(
                "1.0",
                Instant.parse("2026-12-21T11:00:00Z"),
                "deps.dev/v3",
                PackageRef.parse("npm:unlicensed-lib@1.0.0"),
                new Coverage(true, true, true, true, null),
                new PackageEvidence(Instant.parse("2026-01-01T00:00:00Z"), false, List.of(), List.of()),
                List.of(),
                new ProjectEvidence("github.com/example/unlicensed", 100, 10, 5, 7.2, "2026-12-15")
        );

        DecisionRecord record = evaluator.evaluate(snapshot, PolicyConfig.defaults(), FIXED_CLOCK);

        assertEquals(Verdict.FAIL, record.verdict());
        assertTrue(record.findings().stream()
                .anyMatch(f -> f.ruleId().equals("MISSING_LICENSE") && f.status() == FindingStatus.FAIL));
        assertEquals(DecisionRecord.LEGAL_DISCLAIMER, record.legalDisclaimer());
    }

    @Test
    void transitiveCriticalVulnerabilityFailsGateEvenWhenDirectIsClean() {
        EvidenceSnapshot snapshot = snapshotWithTransitiveLog4j("maven:com.example:clean-wrapper@1.2.0");

        DecisionRecord record = evaluator.evaluate(snapshot, PolicyConfig.defaults(), FIXED_CLOCK);

        assertEquals(Verdict.FAIL, record.verdict());
        assertTrue(record.findings().stream()
                .anyMatch(f -> f.ruleId().equals("TRANSITIVE_VULNERABILITY")
                        && f.status() == FindingStatus.FAIL
                        && f.message().contains("CVE-2021-44228")));
    }

    @Test
    void activeExactVersionAdvisoryWaiverConvertsFindingToWaivedAndPasses() {
        EvidenceSnapshot snapshot = snapshotWithTransitiveLog4j("maven:com.example:clean-wrapper@1.2.0");

        // Waiver binds to the EXACT transitive package version and matches by CVE alias.
        WaiverConfig waivers = new WaiverConfig("1.0", List.of(
                new WaiverEntry(
                        "W-2026-010",
                        "maven:org.apache.logging.log4j:log4j-core@2.14.1",
                        "CVE-2021-44228",
                        null,
                        "sec-team@example.com",
                        "Offline internal script only; upgrade queued",
                        LocalDate.of(2027, 1, 31)
                )
        ));

        DecisionRecord record = evaluator.evaluate(snapshot, PolicyConfig.defaults(), waivers, FIXED_CLOCK);

        assertEquals(Verdict.PASS, record.verdict());
        assertTrue(record.findings().stream()
                .anyMatch(f -> f.ruleId().equals("TRANSITIVE_VULNERABILITY")
                        && f.status() == FindingStatus.WAIVED
                        && f.message().contains("W-2026-010")));
    }

    @Test
    void waiverForVersion12NeverCoversVersion13() {
        EvidenceSnapshot v13 = new EvidenceSnapshot(
                "1.0",
                Instant.parse("2026-12-21T11:00:00Z"),
                "deps.dev/v3",
                PackageRef.parse("npm:some-lib@1.3.0"),
                new Coverage(true, true, true, true, null),
                new PackageEvidence(
                        Instant.parse("2026-12-01T00:00:00Z"),
                        false,
                        List.of("MIT"),
                        List.of(new AdvisoryEvidence("GHSA-1111", List.of("CVE-2026-1111"), "Critical bug", 9.1, "https://osv.dev"))
                ),
                List.of(),
                new ProjectEvidence("github.com/example/some-lib", 100, 10, 2, 7.5, "2026-12-15")
        );

        // Waiver was granted for 1.2.0 — must NOT apply to 1.3.0!
        WaiverConfig waivers = new WaiverConfig("1.0", List.of(
                new WaiverEntry(
                        "W-2026-011",
                        "npm:some-lib@1.2.0",
                        "CVE-2026-1111",
                        null,
                        "sec-team@example.com",
                        "Accepted on 1.2.0 only",
                        LocalDate.of(2027, 3, 1)
                )
        ));

        DecisionRecord record = evaluator.evaluate(v13, PolicyConfig.defaults(), waivers, FIXED_CLOCK);
        assertEquals(Verdict.FAIL, record.verdict());
        assertTrue(record.findings().stream()
                .anyMatch(f -> f.ruleId().equals("DIRECT_VULNERABILITY") && f.status() == FindingStatus.FAIL));
    }

    @Test
    void expiredWaiverEvaluatesAsFailAndDoesNotSuppressUnderlyingFinding() {
        EvidenceSnapshot snapshot = new EvidenceSnapshot(
                "1.0",
                Instant.parse("2026-12-21T11:00:00Z"),
                "deps.dev/v3",
                PackageRef.parse("npm:some-lib@1.2.0"),
                new Coverage(true, true, true, true, null),
                new PackageEvidence(Instant.parse("2026-01-01T00:00:00Z"), false, List.of("MIT"), List.of()),
                List.of(),
                new ProjectEvidence("github.com/example/some-lib", 50, 5, 1, 3.2, "2026-12-15")
        );

        // Expired yesterday (2026-12-20 vs FIXED_CLOCK 2026-12-21) -> must hard-FAIL even though Scorecard was only a WARN!
        WaiverConfig expiredWaivers = new WaiverConfig("1.0", List.of(
                new WaiverEntry(
                        "W-2026-OLD",
                        "npm:some-lib@1.2.0",
                        null,
                        "LOW_SCORECARD_SCORE",
                        "eng-lead@example.com",
                        "Temporary exception",
                        LocalDate.of(2026, 12, 20)
                )
        ));

        DecisionRecord record = evaluator.evaluate(snapshot, PolicyConfig.defaults(), expiredWaivers, FIXED_CLOCK);
        assertEquals(Verdict.FAIL, record.verdict());
        assertTrue(record.findings().stream()
                .anyMatch(f -> f.ruleId().equals("EXPIRED_WAIVER") && f.status() == FindingStatus.FAIL));
        assertTrue(record.findings().stream()
                .anyMatch(f -> f.ruleId().equals("LOW_SCORECARD_SCORE") && f.status() == FindingStatus.WARN));
    }

    @Test
    void waiverYamlValidationRejectsUnscopedOrUnknownFields(@TempDir Path tempDir) throws Exception {
        // Both advisoryId and ruleId omitted -> invalid
        assertThrows(IllegalArgumentException.class, () -> new WaiverEntry(
                "W-BAD", "npm:lodash@4.17.21", null, null, "owner", "reason", LocalDate.of(2027, 1, 1)));

        // Unknown YAML key -> Jackson fails loudly
        Path badYaml = tempDir.resolve("bad-waivers.yaml");
        Files.writeString(badYaml, "waiverSchemaVersion: \"1.0\"\nunknownField: true\n");
        assertThrows(Exception.class, () -> WaiverConfig.fromYaml(badYaml));
    }

    @Test
    void unavailableTransitiveGraphProducesUnknownAndFollowsOnUnknownPolicy() {
        EvidenceSnapshot snapshot = new EvidenceSnapshot(
                "1.0",
                Instant.parse("2026-12-21T11:00:00Z"),
                "deps.dev/v3",
                PackageRef.parse("npm:brand-new-pkg@2.0.0"),
                new Coverage(true, false, true, true, "deps.dev GetDependencies deprecated for new releases"),
                new PackageEvidence(Instant.parse("2026-12-18T00:00:00Z"), false, List.of("MIT"), List.of()),
                List.of(),
                new ProjectEvidence("github.com/example/brand-new", 200, 15, 2, 7.5, "2026-12-15")
        );

        DecisionRecord warnRecord = evaluator.evaluate(snapshot, PolicyConfig.defaults(), FIXED_CLOCK);
        assertEquals(Verdict.WARN, warnRecord.verdict());

        PolicyConfig strictUnknownPolicy = new PolicyConfig(
                "strict-1.0", "1.0", null, null, null, null, null, null, null, PolicyConfig.UnknownAction.FAIL
        );
        DecisionRecord failRecord = evaluator.evaluate(snapshot, strictUnknownPolicy, FIXED_CLOCK);
        assertEquals(Verdict.FAIL, failRecord.verdict());
    }

    @Test
    void schemaMismatchThrowsAndSanitizerEscapesTerminalAndMarkdown() {
        EvidenceSnapshot oldSnapshot = new EvidenceSnapshot(
                "0.9",
                Instant.parse("2025-01-01T00:00:00Z"),
                "deps.dev/v3",
                PackageRef.parse("npm:lodash@4.17.21"),
                new Coverage(true, true, true, true, null),
                new PackageEvidence(Instant.parse("2021-02-20T00:00:00Z"), false, List.of("MIT"), List.of()),
                List.of(),
                null
        );
        assertThrows(SchemaMismatchException.class,
                () -> evaluator.evaluate(oldSnapshot, PolicyConfig.defaults(), FIXED_CLOCK));

        assertEquals(64, SnapshotHasher.sha256(oldSnapshot).length());

        String malicious = "\u001B[31mFAKE\u001B[0m | <script>alert(1)</script> [click](http://evil)";
        assertEquals("FAKE | <script>alert(1)</script> [click](http://evil)", TerminalSanitizer.sanitize(malicious));
        String md = TerminalSanitizer.sanitizeForMarkdown(malicious);
        assertFalse(md.contains("<script>"));
        assertTrue(md.contains("\\|"));
        assertTrue(md.contains("&lt;script&gt;"));
    }

    private static EvidenceSnapshot snapshotWithTransitiveLog4j(String directCoord) {
        TransitivePackageEvidence log4j = new TransitivePackageEvidence(
                "maven",
                "org.apache.logging.log4j:log4j-core",
                "2.14.1",
                "INDIRECT",
                true,
                List.of("Apache-2.0"),
                List.of(new AdvisoryEvidence(
                        "GHSA-jfh8-c2jp-5v3q",
                        List.of("CVE-2021-44228"),
                        "Remote code injection in Log4j",
                        10.0,
                        "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q"
                ))
        );
        return new EvidenceSnapshot(
                "1.0",
                Instant.parse("2026-12-21T11:00:00Z"),
                "deps.dev/v3",
                PackageRef.parse(directCoord),
                new Coverage(true, true, true, true, null),
                new PackageEvidence(Instant.parse("2026-05-01T00:00:00Z"), false, List.of("MIT OR Apache-2.0"), List.of()),
                List.of(log4j),
                new ProjectEvidence("github.com/example/clean-wrapper", 500, 40, 8, 8.1, "2026-12-10")
        );
    }
}
