package com.depvet.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Set;

/**
 * Policy-as-code configuration loaded from a YAML file (or built-in defaults).
 *
 * <p>{@code @JsonIgnoreProperties(ignoreUnknown = false)} rejects unknown YAML keys immediately so
 * typos in security rules never silently weaken policy enforcement.
 *
 * @param policyVersion          human-readable version tag recorded inside every {@link DecisionRecord}
 * @param requiredSnapshotSchema snapshot schema version required by this policy
 * @param failOnCvssAtLeast      minimum CVSS v3 score that causes a {@code FAIL} finding (default {@code 7.0})
 * @param warnOnCvssAtLeast      minimum CVSS v3 score that causes a {@code WARN} finding (default {@code 4.0})
 * @param failOnDeprecated       if {@code true}, deprecated versions produce {@code FAIL}; otherwise {@code WARN}
 * @param warnBelowScorecard     OpenSSF Scorecard threshold below which a {@code WARN} finding is emitted (default {@code 5.0})
 * @param allowedLicenses        SPDX identifiers automatically allowed
 * @param deniedLicenses         SPDX identifiers that automatically produce a {@code FAIL} finding
 * @param onMissingLicense       action when a package declares no license ({@code FAIL} or {@code WARN})
 * @param onUnknown              overall verdict impact when any {@code UNKNOWN} finding exists ({@code WARN} or {@code FAIL})
 */
@JsonIgnoreProperties(ignoreUnknown = false)
public record PolicyConfig(
        String policyVersion,
        String requiredSnapshotSchema,
        Double failOnCvssAtLeast,
        Double warnOnCvssAtLeast,
        Boolean failOnDeprecated,
        Double warnBelowScorecard,
        Set<String> allowedLicenses,
        Set<String> deniedLicenses,
        MissingLicenseAction onMissingLicense,
        UnknownAction onUnknown
) {

    /** Policy action when a package has no declared license metadata (factual finding, never UNKNOWN). */
    public enum MissingLicenseAction {
        /** Treat missing license as a hard policy failure. */
        FAIL,
        /** Treat missing license as a warning for manual review. */
        WARN
    }

    /** Policy action when upstream coverage gaps produce {@code UNKNOWN} findings. */
    public enum UnknownAction {
        /** Downgrade overall verdict to {@code WARN} when data is missing (default). */
        WARN,
        /** Fail closed ({@code FAIL}) whenever required evidence is missing. */
        FAIL
    }

    /** Default permissive SPDX licenses allowed out of the box. */
    public static final Set<String> DEFAULT_ALLOWED_LICENSES = Set.of(
            "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "Unlicense"
    );

    /** Default strong-copyleft and source-available SPDX licenses flagged as denied out of the box. */
    public static final Set<String> DEFAULT_DENIED_LICENSES = Set.of(
            "AGPL-3.0-only", "AGPL-3.0-or-later",
            "GPL-3.0-only", "GPL-3.0-or-later",
            "GPL-2.0-only", "GPL-2.0-or-later",
            "SSPL-1.0"
    );

    /**
     * Compact constructor that fills in safe defaults for omitted YAML fields and validates thresholds.
     *
     * @throws IllegalArgumentException if {@code warnOnCvssAtLeast} exceeds {@code failOnCvssAtLeast}
     */
    public PolicyConfig {
        policyVersion = (policyVersion == null || policyVersion.isBlank()) ? "default-1.0" : policyVersion;
        requiredSnapshotSchema = (requiredSnapshotSchema == null || requiredSnapshotSchema.isBlank())
                ? EvidenceSnapshot.CURRENT_SCHEMA_VERSION : requiredSnapshotSchema;
        failOnCvssAtLeast = failOnCvssAtLeast == null ? 7.0 : failOnCvssAtLeast;
        warnOnCvssAtLeast = warnOnCvssAtLeast == null ? 4.0 : warnOnCvssAtLeast;
        failOnDeprecated = failOnDeprecated == null ? Boolean.TRUE : failOnDeprecated;
        warnBelowScorecard = warnBelowScorecard == null ? 5.0 : warnBelowScorecard;
        allowedLicenses = allowedLicenses == null ? DEFAULT_ALLOWED_LICENSES : Set.copyOf(allowedLicenses);
        deniedLicenses = deniedLicenses == null ? DEFAULT_DENIED_LICENSES : Set.copyOf(deniedLicenses);
        onMissingLicense = onMissingLicense == null ? MissingLicenseAction.FAIL : onMissingLicense;
        onUnknown = onUnknown == null ? UnknownAction.WARN : onUnknown;

        // Prevent misconfigured thresholds where WARN would be stricter than FAIL.
        if (warnOnCvssAtLeast > failOnCvssAtLeast) {
            throw new IllegalArgumentException(
                    "Invalid policy: warnOnCvssAtLeast (" + warnOnCvssAtLeast
                            + ") cannot exceed failOnCvssAtLeast (" + failOnCvssAtLeast + ")");
        }
    }

    /**
     * Returns the built-in default policy configuration.
     *
     * @return default {@link PolicyConfig}
     */
    public static PolicyConfig defaults() {
        return new PolicyConfig(null, null, null, null, null, null, null, null, null, null);
    }

    /**
     * Loads a {@link PolicyConfig} from a YAML file on disk.
     *
     * @param yamlFile path to the YAML policy file
     * @return parsed and validated {@link PolicyConfig}
     * @throws IOException if the file cannot be read or contains invalid YAML / unknown fields
     */
    public static PolicyConfig fromYaml(Path yamlFile) throws IOException {
        YAMLMapper mapper = new YAMLMapper();
        PolicyConfig loaded = mapper.readValue(yamlFile.toFile(), PolicyConfig.class);
        return loaded == null ? defaults() : loaded;
    }
}
