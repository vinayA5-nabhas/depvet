package com.depvet.model;

import java.util.Locale;
import java.util.Set;

/**
 * Immutable identifier for a specific open-source package version in {@code ECOSYSTEM:NAME@VERSION} format.
 *
 * <p>Examples:
 * <ul>
 *   <li>{@code maven:org.apache.logging.log4j:log4j-core@2.14.1}</li>
 *   <li>{@code npm:@colors/colors@1.5.0}</li>
 *   <li>{@code pypi:requests@2.32.3}</li>
 * </ul>
 *
 * <p>DepVet is strictly <em>package-first</em>: every vetting verdict and waiver applies to an exact
 * published version so vulnerability matching is delegated accurately to {@code deps.dev}.
 *
 * @param system  normalized lowercase ecosystem name (e.g., {@code maven}, {@code npm}, {@code pypi})
 * @param name    exact package coordinate inside the ecosystem (e.g., {@code group:artifact} or {@code @scope/pkg})
 * @param version exact version string (must be non-empty; ranges or floating tags are rejected)
 */
public record PackageRef(String system, String name, String version) {

    /** Ecosystems supported by Google's {@code deps.dev} v3 API. */
    public static final Set<String> SUPPORTED_SYSTEMS = Set.of(
            "maven", "npm", "pypi", "go", "cargo", "nuget", "rubygems"
    );

    /**
     * Compact constructor that normalizes and validates every coordinate component.
     *
     * @throws IllegalArgumentException if any field is null, empty, unsupported, or contains whitespace/control chars
     */
    public PackageRef {
        // Step 1: Reject null arguments immediately so callers never see NullPointerExceptions later.
        if (system == null || name == null || version == null) {
            throw new IllegalArgumentException("system, name, and version must not be null");
        }

        // Step 2: Normalize ecosystem to lowercase (deps.dev accepts lowercase system names in URL paths).
        system = system.trim().toLowerCase(Locale.ROOT);
        name = name.trim();
        version = version.trim();

        // Step 3: Validate ecosystem against the known deps.dev allowlist.
        if (!SUPPORTED_SYSTEMS.contains(system)) {
            throw new IllegalArgumentException(
                    "Unsupported ecosystem '" + system + "'. Supported: " + SUPPORTED_SYSTEMS);
        }

        // Step 4: Ensure both package name and exact version are non-empty.
        if (name.isEmpty() || version.isEmpty()) {
            throw new IllegalArgumentException("Package name and version must not be empty");
        }

        // Step 5: Block spaces or control characters (prevents malformed URLs or copy-paste bugs).
        if (containsControlOrWhitespace(name) || containsControlOrWhitespace(version)) {
            throw new IllegalArgumentException(
                    "Package name and version must not contain whitespace or control characters");
        }
    }

    /**
     * Parses a raw CLI target string formatted as {@code ECOSYSTEM:NAME@VERSION}.
     *
     * <p>Splits on the <strong>first</strong> {@code :} (so Maven {@code groupId:artifactId} stays intact)
     * and on the <strong>last</strong> {@code @} (so scoped npm names like {@code @scope/pkg@1.0.0} stay intact).
     *
     * @param raw raw target string supplied by the user
     * @return a validated {@link PackageRef} instance
     * @throws IllegalArgumentException if the string does not match {@code ECOSYSTEM:NAME@VERSION}
     */
    public static PackageRef parse(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Target must be formatted as ECOSYSTEM:NAME@VERSION");
        }
        String trimmed = raw.trim();

        // Split on FIRST ':' so Maven coordinates containing another ':' remain intact inside name.
        int colonIdx = trimmed.indexOf(':');
        if (colonIdx <= 0 || colonIdx == trimmed.length() - 1) {
            throw new IllegalArgumentException(
                    "Missing ecosystem prefix in '" + raw + "'. Expected ECOSYSTEM:NAME@VERSION");
        }

        String system = trimmed.substring(0, colonIdx);
        String remainder = trimmed.substring(colonIdx + 1);

        // Split on LAST '@' so scoped npm names starting with '@' keep their scope inside name.
        int atIdx = remainder.lastIndexOf('@');
        if (atIdx <= 0 || atIdx == remainder.length() - 1) {
            throw new IllegalArgumentException(
                    "Missing exact version in '" + raw + "'. Expected ECOSYSTEM:NAME@VERSION");
        }

        String name = remainder.substring(0, atIdx);
        String version = remainder.substring(atIdx + 1);
        return new PackageRef(system, name, version);
    }

    /**
     * Returns the canonical {@code ecosystem:name@version} string used across reports, findings, and waivers.
     *
     * @return canonical package coordinate string
     */
    public String canonicalId() {
        return system + ":" + name + "@" + version;
    }

    /** Returns {@code true} if the string contains any whitespace or ISO control character. */
    private static boolean containsControlOrWhitespace(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isWhitespace(c) || Character.isISOControl(c)) {
                return true;
            }
        }
        return false;
    }
}
