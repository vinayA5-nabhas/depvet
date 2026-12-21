package com.depvet.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Locale;

/**
 * Repo-committed waiver configuration loaded from {@code .vet/waivers.yaml} (or {@code --waivers}).
 *
 * <p><strong>Governance &amp; safety guarantees (M2):</strong>
 * <ul>
 *   <li>Every waiver MUST pin an exact {@code ECOSYSTEM:NAME@VERSION} via {@link PackageRef#parse(String)}.
 *       A waiver granted for {@code lib@1.2} will never silently cover {@code lib@1.3}.</li>
 *   <li>Every waiver MUST bind to <strong>exactly one</strong> of {@code advisoryId} or {@code ruleId}—
 *       blanket "ignore everything on repo X" waivers are rejected at load time.</li>
 *   <li>Every waiver MUST include {@code id}, {@code owner}, {@code reason}, and an ISO {@code expires} date.</li>
 *   <li>Unknown YAML fields fail loudly ({@code ignoreUnknown = false}) so typos never silently skip a waiver.</li>
 * </ul>
 *
 * @param waiverSchemaVersion schema version string (defaults to {@value #CURRENT_SCHEMA_VERSION})
 * @param waivers             immutable list of validated {@link WaiverEntry} definitions
 */
@JsonIgnoreProperties(ignoreUnknown = false)
public record WaiverConfig(
        String waiverSchemaVersion,
        List<WaiverEntry> waivers
) {
    /** Current waiver file schema version. */
    public static final String CURRENT_SCHEMA_VERSION = "1.0";

    /** Conventional repo-committed waiver file path checked automatically when {@code --waivers} is omitted. */
    public static final Path DEFAULT_REPO_PATH = Path.of(".vet", "waivers.yaml");

    /** Compact constructor applying defaults and defensive list copying. */
    public WaiverConfig {
        waiverSchemaVersion = (waiverSchemaVersion == null || waiverSchemaVersion.isBlank())
                ? CURRENT_SCHEMA_VERSION : waiverSchemaVersion;
        waivers = waivers == null ? List.of() : List.copyOf(waivers);
    }

    /**
     * Returns an empty waiver configuration containing zero waivers.
     *
     * @return empty {@link WaiverConfig}
     */
    public static WaiverConfig empty() {
        return new WaiverConfig(CURRENT_SCHEMA_VERSION, List.of());
    }

    /**
     * Loads and strictly validates waivers from a YAML file on disk.
     *
     * @param yamlFile path to the YAML waivers file
     * @return parsed and validated {@link WaiverConfig}
     * @throws IOException if the file cannot be read or contains invalid YAML / unknown fields
     */
    public static WaiverConfig fromYaml(Path yamlFile) throws IOException {
        // Register JavaTimeModule so ISO LocalDate strings like "2027-03-31" deserialize cleanly.
        YAMLMapper mapper = YAMLMapper.builder()
                .addModule(new JavaTimeModule())
                .build();
        WaiverConfig loaded = mapper.readValue(yamlFile.toFile(), WaiverConfig.class);
        return loaded == null ? empty() : loaded;
    }

    /**
     * Loads waivers from an explicit path if provided, otherwise auto-loads {@code .vet/waivers.yaml}
     * if that file exists in the current working directory.
     *
     * @param explicitPath optional user-supplied {@code --waivers} path (may be null)
     * @return loaded {@link WaiverConfig}, or {@link #empty()} when no file is present
     * @throws IOException if the specified or default waiver file exists but is invalid
     */
    public static WaiverConfig loadDefaultOrExplicit(Path explicitPath) throws IOException {
        if (explicitPath != null) {
            return fromYaml(explicitPath);
        }
        if (Files.isRegularFile(DEFAULT_REPO_PATH)) {
            return fromYaml(DEFAULT_REPO_PATH);
        }
        return empty();
    }

    /**
     * Single exact-version, scoped, expiring waiver entry.
     *
     * @param id         unique human-readable waiver identifier (e.g., {@code W-2026-001})
     * @param target     exact pinned package coordinate ({@code ECOSYSTEM:NAME@VERSION})
     * @param advisoryId optional advisory ID or CVE alias (mutually exclusive with {@code ruleId})
     * @param ruleId     optional rule identifier such as {@code LOW_SCORECARD_SCORE} (mutually exclusive with {@code advisoryId})
     * @param owner      responsible engineer or security team who approved the exception
     * @param reason     documented rationale explaining why the risk is temporarily accepted
     * @param expires    inclusive UTC expiration date ({@code YYYY-MM-DD}); after this date, evaluation fails
     */
    @JsonIgnoreProperties(ignoreUnknown = false)
    public record WaiverEntry(
            String id,
            String target,
            String advisoryId,
            String ruleId,
            String owner,
            String reason,
            LocalDate expires
    ) {
        /**
         * Compact constructor enforcing exact version pinning, single-scope binding, and required audit metadata.
         *
         * @throws IllegalArgumentException if any required field is missing or scope is invalid
         */
        public WaiverEntry {
            if (id == null || id.isBlank()) {
                throw new IllegalArgumentException("Waiver 'id' must not be blank");
            }
            id = id.trim();

            // Enforce exact ECOSYSTEM:NAME@VERSION pinning by delegating to PackageRef.parse().
            if (target == null || target.isBlank()) {
                throw new IllegalArgumentException("Waiver '" + id + "' must specify exact 'target' (ECOSYSTEM:NAME@VERSION)");
            }
            target = PackageRef.parse(target).canonicalId();

            boolean hasAdvisory = advisoryId != null && !advisoryId.isBlank();
            boolean hasRule = ruleId != null && !ruleId.isBlank();

            // Exactly one scope field must be provided: never allow blanket unscoped waivers.
            if (hasAdvisory == hasRule) {
                throw new IllegalArgumentException(
                        "Waiver '" + id + "' must specify exactly one of 'advisoryId' or 'ruleId'");
            }
            advisoryId = hasAdvisory ? advisoryId.trim() : null;
            ruleId = hasRule ? ruleId.trim().toUpperCase(Locale.ROOT) : null;

            if (owner == null || owner.isBlank()) {
                throw new IllegalArgumentException("Waiver '" + id + "' must specify 'owner'");
            }
            owner = owner.trim();

            if (reason == null || reason.isBlank()) {
                throw new IllegalArgumentException("Waiver '" + id + "' must specify 'reason'");
            }
            reason = reason.trim();

            if (expires == null) {
                throw new IllegalArgumentException("Waiver '" + id + "' must specify an ISO 'expires' date (YYYY-MM-DD)");
            }
        }

        /**
         * Returns {@code true} if this waiver has expired relative to {@code todayUtc}.
         * A waiver is active through its expiration date and expires on the following day.
         *
         * @param todayUtc current UTC date derived from the evaluation {@link java.time.Clock}
         * @return {@code true} when {@code expires} is strictly before {@code todayUtc}
         */
        public boolean isExpiredOn(LocalDate todayUtc) {
            return expires.isBefore(todayUtc);
        }

        /**
         * Checks whether this waiver matches an advisory ID or any of its aliases (e.g., CVE number).
         *
         * @param packageTarget canonical {@code ecosystem:name@version} of the affected package
         * @param primaryId     primary advisory ID (e.g., GHSA)
         * @param aliases       alternate advisory aliases (e.g., CVE IDs)
         * @return {@code true} if target matches exactly and {@code advisoryId} matches primary ID or an alias
         */
        public boolean matchesAdvisory(String packageTarget, String primaryId, List<String> aliases) {
            if (advisoryId == null || !target.equals(packageTarget)) {
                return false;
            }
            if (advisoryId.equalsIgnoreCase(primaryId)) {
                return true;
            }
            return aliases.stream().anyMatch(alias -> advisoryId.equalsIgnoreCase(alias));
        }

        /**
         * Checks whether this waiver matches a specific policy rule on an exact package version.
         *
         * @param packageTarget canonical {@code ecosystem:name@version} of the package under evaluation
         * @param findingRuleId machine-readable rule identifier (e.g., {@code LOW_SCORECARD_SCORE})
         * @return {@code true} if target and rule ID both match
         */
        public boolean matchesRule(String packageTarget, String findingRuleId) {
            return ruleId != null
                    && target.equals(packageTarget)
                    && ruleId.equalsIgnoreCase(findingRuleId);
        }
    }
}
