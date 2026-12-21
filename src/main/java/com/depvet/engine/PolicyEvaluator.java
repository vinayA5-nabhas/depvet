package com.depvet.engine;

import com.depvet.model.DecisionRecord;
import com.depvet.model.DecisionRecord.Finding;
import com.depvet.model.DecisionRecord.FindingStatus;
import com.depvet.model.DecisionRecord.Scope;
import com.depvet.model.DecisionRecord.Verdict;
import com.depvet.model.EvidenceSnapshot;
import com.depvet.model.EvidenceSnapshot.AdvisoryEvidence;
import com.depvet.model.EvidenceSnapshot.Coverage;
import com.depvet.model.EvidenceSnapshot.PackageEvidence;
import com.depvet.model.EvidenceSnapshot.ProjectEvidence;
import com.depvet.model.EvidenceSnapshot.TransitivePackageEvidence;
import com.depvet.model.PolicyConfig;
import com.depvet.model.WaiverConfig;
import com.depvet.model.WaiverConfig.WaiverEntry;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Pure offline policy engine that evaluates an {@link EvidenceSnapshot} against a {@link PolicyConfig}
 * and optional {@link WaiverConfig} to produce an auditable {@link DecisionRecord}.
 *
 * <p><strong>Milestone 2 waiver rules:</strong>
 * <ul>
 *   <li>Active waivers matching the exact pinned {@code ECOSYSTEM:NAME@VERSION} and advisory/rule ID
 *       convert the matched finding to {@link FindingStatus#WAIVED} with full audit details.</li>
 *   <li>Expired waivers targeting the direct package or any resolved transitive dependency emit
 *       an {@code EXPIRED_WAIVER} ({@link FindingStatus#FAIL}) finding and do NOT suppress the underlying issue.</li>
 *   <li>Waivers for unrelated packages in a shared repo-wide {@code .vet/waivers.yaml} are ignored.</li>
 * </ul>
 */
public class PolicyEvaluator {

    /**
     * Creates a stateless {@link PolicyEvaluator} instance.
     */
    public PolicyEvaluator() {}

    /**
     * Evaluates an evidence snapshot against a policy with no waivers applied.
     *
     * @param snapshot collected package evidence snapshot
     * @param policy   policy rules to enforce
     * @param clock    clock used to stamp {@code evaluatedAt}
     * @return immutable {@link DecisionRecord}
     * @throws SchemaMismatchException if snapshot schema version mismatches policy requirements
     */
    public DecisionRecord evaluate(EvidenceSnapshot snapshot, PolicyConfig policy, Clock clock) {
        return evaluate(snapshot, policy, WaiverConfig.empty(), clock);
    }

    /**
     * Evaluates an evidence snapshot against a policy and an exact-version expiring waiver set.
     *
     * @param snapshot collected package evidence snapshot
     * @param policy   policy rules to enforce
     * @param waivers  repo-committed or explicit waivers configuration (null treated as empty)
     * @param clock    clock used to stamp {@code evaluatedAt} and check waiver expiration dates in UTC
     * @return immutable {@link DecisionRecord}
     * @throws SchemaMismatchException if snapshot schema version mismatches policy requirements
     */
    public DecisionRecord evaluate(
            EvidenceSnapshot snapshot,
            PolicyConfig policy,
            WaiverConfig waivers,
            Clock clock
    ) {
        Objects.requireNonNull(snapshot, "snapshot must not be null");
        Objects.requireNonNull(policy, "policy must not be null");
        Objects.requireNonNull(clock, "clock must not be null");

        WaiverConfig activeConfig = waivers == null ? WaiverConfig.empty() : waivers;

        // Step 1: Verify snapshot schema compatibility before reading any fields.
        if (!Objects.equals(policy.requiredSnapshotSchema(), snapshot.schemaVersion())) {
            throw new SchemaMismatchException(policy.requiredSnapshotSchema(), snapshot.schemaVersion());
        }

        LocalDate todayUtc = Instant.now(clock).atZone(ZoneOffset.UTC).toLocalDate();
        List<Finding> findings = new ArrayList<>();
        String targetId = snapshot.target().canonicalId();
        Coverage coverage = snapshot.coverage();

        // Step 2: Check for expired waivers targeting the direct package or any transitive package in scope.
        // Per the locked spec, an expired waiver MUST evaluate as FAIL.
        evaluateExpiredWaivers(snapshot, activeConfig, todayUtc, findings);

        // Step 3: If deps.dev did not index this package version (HTTP 404), stop early with UNKNOWN (unless waived).
        if (coverage == null || !coverage.packageIndexed()) {
            addWithRuleWaiver(
                    new Finding(
                            "PACKAGE_NOT_INDEXED",
                            FindingStatus.UNKNOWN,
                            Scope.COVERAGE,
                            targetId,
                            "Package version was not found in deps.dev; no package evidence could be evaluated."
                    ),
                    targetId,
                    activeConfig,
                    todayUtc,
                    findings
            );
            return buildRecord(snapshot, policy, clock, findings);
        }

        // Step 4: Surface any partial upstream coverage gaps explicitly as UNKNOWN findings.
        evaluateCoverageGaps(snapshot, targetId, coverage, activeConfig, todayUtc, findings);

        // Step 5: Evaluate the direct package (deprecation, direct CVEs, direct SPDX licenses).
        PackageEvidence direct = snapshot.directPackage();
        if (direct != null) {
            if (direct.deprecated()) {
                FindingStatus status = Boolean.TRUE.equals(policy.failOnDeprecated())
                        ? FindingStatus.FAIL : FindingStatus.WARN;
                addWithRuleWaiver(
                        new Finding(
                                "PACKAGE_DEPRECATED",
                                status,
                                Scope.DIRECT,
                                targetId,
                                "Package version is marked deprecated upstream."
                        ),
                        targetId,
                        activeConfig,
                        todayUtc,
                        findings
                );
            }
            evaluateAdvisories(direct.advisories(), Scope.DIRECT, targetId, policy, activeConfig, todayUtc, findings);
            evaluateLicenses(direct.licenses(), Scope.DIRECT, targetId, policy, activeConfig, todayUtc, findings);
        }

        // Step 6: Evaluate transitive dependencies (vulnerabilities + licenses only; no per-repo health).
        evaluateTransitives(snapshot, targetId, coverage, policy, activeConfig, todayUtc, findings);

        // Step 7: Evaluate OpenSSF Scorecard on the direct package's linked source repository.
        evaluateScorecard(snapshot, targetId, coverage, policy, activeConfig, todayUtc, findings);

        return buildRecord(snapshot, policy, clock, findings);
    }

    /**
     * Emits {@code EXPIRED_WAIVER} ({@code FAIL}) for any waiver targeting the direct package or
     * any resolved transitive package whose {@code expires} date is strictly before {@code todayUtc}.
     */
    private void evaluateExpiredWaivers(
            EvidenceSnapshot snapshot,
            WaiverConfig waivers,
            LocalDate todayUtc,
            List<Finding> findings
    ) {
        if (waivers.waivers().isEmpty()) {
            return;
        }

        String directTarget = snapshot.target().canonicalId();
        Set<String> transitiveTargets = new LinkedHashSet<>();
        for (TransitivePackageEvidence dep : snapshot.transitivePackages()) {
            transitiveTargets.add(dep.canonicalId());
        }

        for (WaiverEntry waiver : waivers.waivers()) {
            boolean matchesDirect = waiver.target().equals(directTarget);
            boolean matchesTransitive = !matchesDirect && transitiveTargets.contains(waiver.target());
            if ((matchesDirect || matchesTransitive) && waiver.isExpiredOn(todayUtc)) {
                String scopeDetail = waiver.advisoryId() != null
                        ? "advisory " + waiver.advisoryId()
                        : "rule " + waiver.ruleId();
                findings.add(new Finding(
                        "EXPIRED_WAIVER",
                        FindingStatus.FAIL,
                        matchesDirect ? Scope.DIRECT : Scope.TRANSITIVE,
                        waiver.target(),
                        String.format("Waiver %s for %s expired on %s (owner=%s): renew or remediate before adoption.",
                                waiver.id(), scopeDetail, waiver.expires(), waiver.owner())
                ));
            }
        }
    }

    /** Records explicit {@code UNKNOWN} findings for any missing upstream data dimensions. */
    private void evaluateCoverageGaps(
            EvidenceSnapshot snapshot,
            String targetId,
            Coverage coverage,
            WaiverConfig waivers,
            LocalDate todayUtc,
            List<Finding> findings
    ) {
        if (!coverage.transitiveGraphAvailable()) {
            String note = (coverage.transitiveGraphNote() != null && !coverage.transitiveGraphNote().isBlank())
                    ? " (" + coverage.transitiveGraphNote() + ")"
                    : "";
            addWithRuleWaiver(
                    new Finding(
                            "TRANSITIVE_GRAPH_UNAVAILABLE",
                            FindingStatus.UNKNOWN,
                            Scope.COVERAGE,
                            targetId,
                            "Resolved transitive dependency graph is unavailable" + note
                                    + "; transitive risk was not evaluated."
                    ),
                    targetId, waivers, todayUtc, findings
            );
        }
        if (!coverage.repoLinked()) {
            addWithRuleWaiver(
                    new Finding(
                            "SOURCE_REPO_UNLINKED",
                            FindingStatus.UNKNOWN,
                            Scope.COVERAGE,
                            targetId,
                            "No source repository is linked in deps.dev for this package version."
                    ),
                    targetId, waivers, todayUtc, findings
            );
        } else if (!coverage.scorecardAvailable()) {
            String repoSubject = snapshot.linkedProject() != null ? snapshot.linkedProject().projectId() : targetId;
            addWithRuleWaiver(
                    new Finding(
                            "SCORECARD_UNAVAILABLE",
                            FindingStatus.UNKNOWN,
                            Scope.COVERAGE,
                            repoSubject,
                            "OpenSSF Scorecard data is not available for the linked source repository."
                    ),
                    targetId, waivers, todayUtc, findings
            );
        }
    }

    /** Evaluates vulnerabilities and licenses across all resolved transitive dependency nodes. */
    private void evaluateTransitives(
            EvidenceSnapshot snapshot,
            String targetId,
            Coverage coverage,
            PolicyConfig policy,
            WaiverConfig waivers,
            LocalDate todayUtc,
            List<Finding> findings
    ) {
        int findingCountBefore = findings.size();

        for (TransitivePackageEvidence dep : snapshot.transitivePackages()) {
            String depId = dep.canonicalId();
            if (!dep.metadataIndexed()) {
                addWithRuleWaiver(
                        new Finding(
                                "TRANSITIVE_METADATA_UNAVAILABLE",
                                FindingStatus.UNKNOWN,
                                Scope.COVERAGE,
                                depId,
                                "Transitive dependency version metadata was not indexed in deps.dev."
                        ),
                        depId, waivers, todayUtc, findings
                );
                continue;
            }
            evaluateAdvisories(dep.advisories(), Scope.TRANSITIVE, depId, policy, waivers, todayUtc, findings);
            evaluateLicenses(dep.licenses(), Scope.TRANSITIVE, depId, policy, waivers, todayUtc, findings);
        }

        // Only emit clean PASS when the graph was available and zero transitive findings were added.
        if (coverage.transitiveGraphAvailable() && findings.size() == findingCountBefore) {
            findings.add(new Finding(
                    "TRANSITIVE_DEPENDENCIES_CLEAN",
                    FindingStatus.PASS,
                    Scope.TRANSITIVE,
                    targetId,
                    "Evaluated " + snapshot.transitivePackages().size()
                            + " transitive dependencies with no policy violations."
            ));
        }
    }

    /** Evaluates the OpenSSF Scorecard score for the direct package's linked source repository. */
    private void evaluateScorecard(
            EvidenceSnapshot snapshot,
            String directTargetId,
            Coverage coverage,
            PolicyConfig policy,
            WaiverConfig waivers,
            LocalDate todayUtc,
            List<Finding> findings
    ) {
        ProjectEvidence project = snapshot.linkedProject();
        if (!coverage.scorecardAvailable() || project == null || project.scorecardOverallScore() == null) {
            return;
        }
        double score = project.scorecardOverallScore();
        if (score < policy.warnBelowScorecard()) {
            addWithRuleWaiver(
                    new Finding(
                            "LOW_SCORECARD_SCORE",
                            FindingStatus.WARN,
                            Scope.DIRECT,
                            project.projectId(),
                            String.format("OpenSSF Scorecard %.1f/10 is below policy threshold %.1f.",
                                    score, policy.warnBelowScorecard())
                    ),
                    directTargetId, waivers, todayUtc, findings
            );
        } else {
            findings.add(new Finding(
                    "SCORECARD_HEALTH",
                    FindingStatus.PASS,
                    Scope.DIRECT,
                    project.projectId(),
                    String.format("OpenSSF Scorecard %.1f/10 meets policy threshold %.1f.",
                            score, policy.warnBelowScorecard())
            ));
        }
    }

    /** Checks each security advisory against CVSS thresholds and active exact-version advisory/rule waivers. */
    private void evaluateAdvisories(
            List<AdvisoryEvidence> advisories,
            Scope scope,
            String subject,
            PolicyConfig policy,
            WaiverConfig waivers,
            LocalDate todayUtc,
            List<Finding> findings
    ) {
        String rulePrefix = scope == Scope.DIRECT ? "DIRECT_VULNERABILITY" : "TRANSITIVE_VULNERABILITY";
        boolean hadFinding = false;

        for (AdvisoryEvidence adv : advisories) {
            String label = adv.aliases().isEmpty()
                    ? adv.id()
                    : adv.id() + " (" + String.join(", ", adv.aliases()) + ")";

            Finding rawFinding = null;
            if (adv.cvss3Score() == null) {
                rawFinding = new Finding(
                        "ADVISORY_SEVERITY_UNKNOWN",
                        FindingStatus.UNKNOWN,
                        scope,
                        subject,
                        label + " has no CVSS v3 score in deps.dev: " + safeTitle(adv.title())
                );
            } else if (adv.cvss3Score() >= policy.failOnCvssAtLeast()) {
                rawFinding = new Finding(
                        rulePrefix,
                        FindingStatus.FAIL,
                        scope,
                        subject,
                        String.format("%s [CVSS %.1f >= %.1f]: %s",
                                label, adv.cvss3Score(), policy.failOnCvssAtLeast(), safeTitle(adv.title()))
                );
            } else if (adv.cvss3Score() >= policy.warnOnCvssAtLeast()) {
                rawFinding = new Finding(
                        rulePrefix,
                        FindingStatus.WARN,
                        scope,
                        subject,
                        String.format("%s [CVSS %.1f >= %.1f]: %s",
                                label, adv.cvss3Score(), policy.warnOnCvssAtLeast(), safeTitle(adv.title()))
                );
            }

            if (rawFinding != null) {
                hadFinding = true;
                Optional<WaiverEntry> match = findActiveAdvisoryOrRuleWaiver(
                        waivers, subject, adv, rawFinding.ruleId(), todayUtc);
                if (match.isPresent()) {
                    findings.add(markWaived(rawFinding, match.get()));
                } else {
                    findings.add(rawFinding);
                }
            }
        }

        if (scope == Scope.DIRECT && !hadFinding) {
            findings.add(new Finding(
                    "DIRECT_VULNERABILITIES_CLEAN",
                    FindingStatus.PASS,
                    Scope.DIRECT,
                    subject,
                    "No direct advisories at or above CVSS " + policy.warnOnCvssAtLeast() + "."
            ));
        }
    }

    /** Checks declared SPDX license strings against policy allowlist/denylist rules and active rule waivers. */
    private void evaluateLicenses(
            List<String> licenses,
            Scope scope,
            String subject,
            PolicyConfig policy,
            WaiverConfig waivers,
            LocalDate todayUtc,
            List<Finding> findings
    ) {
        if (licenses == null || licenses.isEmpty()) {
            FindingStatus status = policy.onMissingLicense() == PolicyConfig.MissingLicenseAction.FAIL
                    ? FindingStatus.FAIL : FindingStatus.WARN;
            addWithRuleWaiver(
                    new Finding(
                            "MISSING_LICENSE",
                            status,
                            scope,
                            subject,
                            "No license metadata declared; absence of a license means no usage rights are granted by default."
                    ),
                    subject, waivers, todayUtc, findings
            );
            return;
        }

        boolean allPassed = true;
        for (String rawExpr : licenses) {
            Finding result = evaluateLicenseExpression(rawExpr, scope, subject, policy);
            if (result.status() != FindingStatus.PASS) {
                allPassed = false;
                addWithRuleWaiver(result, subject, waivers, todayUtc, findings);
            }
        }

        if (scope == Scope.DIRECT && allPassed) {
            findings.add(new Finding(
                    "LICENSE_ALLOWED",
                    FindingStatus.PASS,
                    Scope.DIRECT,
                    subject,
                    "Declared license(s) match policy allowlist: " + String.join(", ", licenses)
            ));
        }
    }

    /** Evaluates a single SPDX license identifier or simple {@code OR}/{@code AND} expression. */
    private Finding evaluateLicenseExpression(
            String rawExpr,
            Scope scope,
            String subject,
            PolicyConfig policy
    ) {
        String expr = stripOuterParens(rawExpr == null ? "" : rawExpr.trim());

        if (expr.equalsIgnoreCase("non-standard")) {
            return new Finding(
                    "NON_STANDARD_LICENSE",
                    FindingStatus.WARN,
                    scope,
                    subject,
                    "License marked 'non-standard' by deps.dev; manual legal review required."
            );
        }

        // Dual license (OR): adopting company may choose any permitted branch.
        if (expr.matches("(?i).*\\s+OR\\s+.*")) {
            List<String> branches = Arrays.stream(expr.split("(?i)\\s+OR\\s+"))
                    .map(s -> stripOuterParens(s.trim()))
                    .toList();
            if (branches.stream().anyMatch(policy.allowedLicenses()::contains)) {
                return new Finding("LICENSE_ALLOWED", FindingStatus.PASS, scope, subject,
                        "Dual license permitted: " + expr);
            }
            if (branches.stream().allMatch(policy.deniedLicenses()::contains)) {
                return new Finding("DENIED_LICENSE", FindingStatus.FAIL, scope, subject,
                        "All dual-license options denied: " + expr);
            }
            return new Finding("UNLISTED_LICENSE", FindingStatus.WARN, scope, subject,
                    "Unlisted dual license requires review: " + expr);
        }

        // Conjunctive license (AND): adopting company must comply with EVERY component license.
        if (expr.matches("(?i).*\\s+AND\\s+.*")) {
            List<String> parts = Arrays.stream(expr.split("(?i)\\s+AND\\s+"))
                    .map(s -> stripOuterParens(s.trim()))
                    .toList();
            if (parts.stream().anyMatch(policy.deniedLicenses()::contains)) {
                return new Finding("DENIED_LICENSE", FindingStatus.FAIL, scope, subject,
                        "Compound license includes denied term: " + expr);
            }
            if (parts.stream().allMatch(policy.allowedLicenses()::contains)) {
                return new Finding("LICENSE_ALLOWED", FindingStatus.PASS, scope, subject,
                        "Compound license permitted: " + expr);
            }
            return new Finding("UNLISTED_LICENSE", FindingStatus.WARN, scope, subject,
                    "Compound license includes unlisted term: " + expr);
        }

        if (policy.deniedLicenses().contains(expr)) {
            return new Finding("DENIED_LICENSE", FindingStatus.FAIL, scope, subject,
                    "Denied license detected: " + expr);
        }
        if (policy.allowedLicenses().contains(expr)) {
            return new Finding("LICENSE_ALLOWED", FindingStatus.PASS, scope, subject,
                    "Permitted license: " + expr);
        }
        return new Finding("UNLISTED_LICENSE", FindingStatus.WARN, scope, subject,
                "License not in allowlist or denylist: " + expr);
    }

    /** Adds a finding after checking whether an active rule-level waiver applies to {@code packageTarget}. */
    private void addWithRuleWaiver(
            Finding finding,
            String packageTarget,
            WaiverConfig waivers,
            LocalDate todayUtc,
            List<Finding> findings
    ) {
        Optional<WaiverEntry> match = waivers.waivers().stream()
                .filter(w -> !w.isExpiredOn(todayUtc))
                .filter(w -> w.matchesRule(packageTarget, finding.ruleId()))
                .findFirst();
        findings.add(match.map(w -> markWaived(finding, w)).orElse(finding));
    }

    /** Looks up an active waiver matching either the advisory ID/alias or the advisory finding's rule ID. */
    private Optional<WaiverEntry> findActiveAdvisoryOrRuleWaiver(
            WaiverConfig waivers,
            String packageTarget,
            AdvisoryEvidence adv,
            String ruleId,
            LocalDate todayUtc
    ) {
        return waivers.waivers().stream()
                .filter(w -> !w.isExpiredOn(todayUtc))
                .filter(w -> w.matchesAdvisory(packageTarget, adv.id(), adv.aliases())
                        || w.matchesRule(packageTarget, ruleId))
                .findFirst();
    }

    /** Converts a finding to {@link FindingStatus#WAIVED} while preserving full original and waiver audit text. */
    private static Finding markWaived(Finding original, WaiverEntry waiver) {
        String auditSuffix = String.format(" [WAIVED by %s | owner=%s | expires=%s | reason=%s]",
                waiver.id(), waiver.owner(), waiver.expires(), waiver.reason());
        return new Finding(
                original.ruleId(),
                FindingStatus.WAIVED,
                original.scope(),
                original.subject(),
                original.message() + auditSuffix
        );
    }

    /** Assembles the final immutable {@link DecisionRecord} with verdict, SHA-256 hash, and disclaimer. */
    private DecisionRecord buildRecord(
            EvidenceSnapshot snapshot,
            PolicyConfig policy,
            Clock clock,
            List<Finding> findings
    ) {
        Verdict verdict = computeVerdict(findings, policy);
        return new DecisionRecord(
                EvidenceSnapshot.CURRENT_SCHEMA_VERSION,
                DecisionRecord.TOOL_VERSION,
                policy.policyVersion(),
                Instant.now(clock),
                snapshot.collectedAt(),
                SnapshotHasher.sha256(snapshot),
                snapshot.target(),
                verdict,
                snapshot.coverage(),
                List.copyOf(findings),
                DecisionRecord.LEGAL_DISCLAIMER
        );
    }

    /**
     * Combines individual findings into a single top-level {@link Verdict}.
     * Precedence: {@code FAIL} &gt; ({@code UNKNOWN} when {@code onUnknown=FAIL}) &gt; {@code WARN}/{@code UNKNOWN} &gt; {@code PASS}.
     * {@code WAIVED} findings remain visible for audit trails without blocking the verdict.
     */
    private Verdict computeVerdict(List<Finding> findings, PolicyConfig policy) {
        boolean hasFail = findings.stream().anyMatch(f -> f.status() == FindingStatus.FAIL);
        boolean hasUnknown = findings.stream().anyMatch(f -> f.status() == FindingStatus.UNKNOWN);
        boolean hasWarn = findings.stream().anyMatch(f -> f.status() == FindingStatus.WARN);

        if (hasFail) {
            return Verdict.FAIL;
        }
        if (hasUnknown && policy.onUnknown() == PolicyConfig.UnknownAction.FAIL) {
            return Verdict.FAIL;
        }
        if (hasWarn || hasUnknown) {
            return Verdict.WARN;
        }
        return Verdict.PASS;
    }

    /** Strips balanced outer parentheses around simple SPDX expressions like {@code (MIT OR Apache-2.0)}. */
    private static String stripOuterParens(String s) {
        while (s.startsWith("(") && s.endsWith(")") && s.length() > 2) {
            s = s.substring(1, s.length() - 1).trim();
        }
        return s;
    }

    /** Ensures blank or null advisory titles render cleanly in finding messages. */
    private static String safeTitle(String title) {
        return (title == null || title.isBlank()) ? "No summary provided" : title;
    }
}
