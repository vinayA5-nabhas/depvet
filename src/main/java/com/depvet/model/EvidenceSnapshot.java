package com.depvet.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import java.time.Instant;
import java.util.List;

/**
 * Versioned, immutable record of all raw facts collected from {@code deps.dev} at a point in time.
 *
 * <p>Schema version {@value #CURRENT_SCHEMA_VERSION} is shared between Milestone 1 and Milestone 2 so
 * snapshots saved with M1 remain 100% replayable with {@code depvet eval}.
 *
 * @param schemaVersion      schema version string (currently {@value #CURRENT_SCHEMA_VERSION})
 * @param collectedAt        UTC timestamp when upstream API data was fetched
 * @param source             identifier of the upstream data source (e.g., {@code deps.dev/v3})
 * @param target             the exact package version evaluated
 * @param coverage           flags explaining which upstream datasets were available vs. missing
 * @param directPackage      metadata, licenses, and advisories for the target package itself (null if unindexed)
 * @param transitivePackages resolved direct/indirect dependency entries (vulnerabilities and licenses only)
 * @param linkedProject      linked source repository and OpenSSF Scorecard metrics (null if unlinked)
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record EvidenceSnapshot(
        String schemaVersion,
        Instant collectedAt,
        String source,
        PackageRef target,
        Coverage coverage,
        PackageEvidence directPackage,
        List<TransitivePackageEvidence> transitivePackages,
        ProjectEvidence linkedProject
) {
    /** Current evidence snapshot schema version expected by v1 policies. */
    public static final String CURRENT_SCHEMA_VERSION = "1.0";

    /** Defensively ensures {@code transitivePackages} is immutable and non-null. */
    public EvidenceSnapshot {
        transitivePackages = transitivePackages == null ? List.of() : List.copyOf(transitivePackages);
    }

    /**
     * Tracks what data {@code deps.dev} actually had available for this package so missing data is
     * surfaced explicitly as {@code UNKNOWN} instead of silently passing as clean.
     *
     * @param packageIndexed           {@code true} if {@code GetVersion} returned HTTP 200 (false on HTTP 404)
     * @param transitiveGraphAvailable {@code true} if {@code GetDependencies} returned a usable dependency graph
     * @param repoLinked               {@code true} if {@code deps.dev} linked at least one source project ID
     * @param scorecardAvailable       {@code true} if OpenSSF Scorecard data was present on the linked project
     * @param transitiveGraphNote      optional human-readable reason when {@code transitiveGraphAvailable} is false
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record Coverage(
            boolean packageIndexed,
            boolean transitiveGraphAvailable,
            boolean repoLinked,
            boolean scorecardAvailable,
            String transitiveGraphNote
    ) {}

    /**
     * Raw package-level evidence for the direct target version.
     *
     * @param publishedAt publish timestamp reported by the upstream registry (may be null)
     * @param deprecated  {@code true} if the package registry marked this version as deprecated
     * @param licenses    SPDX license expressions reported by {@code deps.dev} (empty means none declared)
     * @param advisories  security advisories known to affect this exact package version directly
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record PackageEvidence(
            Instant publishedAt,
            boolean deprecated,
            List<String> licenses,
            List<AdvisoryEvidence> advisories
    ) {
        /** Defensively ensures {@code licenses} and {@code advisories} are immutable and non-null. */
        public PackageEvidence {
            licenses = licenses == null ? List.of() : List.copyOf(licenses);
            advisories = advisories == null ? List.of() : List.copyOf(advisories);
        }
    }

    /**
     * Lightweight evidence for a single transitive (direct or indirect) dependency node.
     * Transitive nodes are evaluated for vulnerabilities and licenses only—never per-repo health.
     *
     * @param system          ecosystem name of the dependency
     * @param name            package name of the dependency
     * @param version         resolved version of the dependency
     * @param relation        relationship reported by {@code deps.dev} ({@code DIRECT} or {@code INDIRECT})
     * @param metadataIndexed {@code true} if {@code deps.dev} returned full version metadata for this node
     * @param licenses        SPDX license expressions declared by this dependency
     * @param advisories      security advisories affecting this exact transitive version
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record TransitivePackageEvidence(
            String system,
            String name,
            String version,
            String relation,
            boolean metadataIndexed,
            List<String> licenses,
            List<AdvisoryEvidence> advisories
    ) {
        /** Defensively ensures {@code licenses} and {@code advisories} are immutable and non-null. */
        public TransitivePackageEvidence {
            licenses = licenses == null ? List.of() : List.copyOf(licenses);
            advisories = advisories == null ? List.of() : List.copyOf(advisories);
        }

        /**
         * Returns the canonical {@code system:name@version} string for this transitive package.
         *
         * @return canonical transitive package identifier
         */
        public String canonicalId() {
            return system + ":" + name + "@" + version;
        }
    }

    /**
     * Security advisory details retrieved from {@code deps.dev}'s OSV-backed advisory endpoint.
     *
     * @param id         primary advisory identifier (typically a GHSA or OSV ID)
     * @param aliases    alternate identifiers such as CVE numbers (e.g., {@code CVE-2021-44228})
     * @param title      short summary title of the vulnerability
     * @param cvss3Score CVSS v3 numeric score (0.1–10.0), or {@code null} when unscored / CVSS v4-only
     * @param url        reference URL for human review
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AdvisoryEvidence(
            String id,
            List<String> aliases,
            String title,
            Double cvss3Score,
            String url
    ) {
        /** Defensively ensures {@code aliases} is immutable and non-null. */
        public AdvisoryEvidence {
            aliases = aliases == null ? List.of() : List.copyOf(aliases);
        }
    }

    /**
     * Source repository and OpenSSF Scorecard summary linked to the direct package.
     *
     * @param projectId             canonical project ID from {@code deps.dev} (e.g., {@code github.com/owner/repo})
     * @param starsCount            repository star count (informational context only)
     * @param forksCount            repository fork count (informational context only)
     * @param openIssuesCount       repository open issue count (informational context only)
     * @param scorecardOverallScore OpenSSF Scorecard overall score (0.0–10.0), or {@code null} if unavailable
     * @param scorecardDate         date the Scorecard scan ran (ISO date string, or {@code null} if unavailable)
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record ProjectEvidence(
            String projectId,
            int starsCount,
            int forksCount,
            int openIssuesCount,
            Double scorecardOverallScore,
            String scorecardDate
    ) {}
}
