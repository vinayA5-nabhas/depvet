package com.depvet.manifest;

import com.depvet.model.BatchReport.SkippedEntry;
import com.depvet.model.PackageRef;

import java.util.List;

/**
 * Result returned by {@link ManifestParser} containing exact pinned {@link PackageRef} targets
 * alongside any unpinned or BOM-managed entries that were transparently skipped.
 *
 * @param manifestType human-readable manifest format detected (e.g., {@code pom.xml}, {@code package.json})
 * @param packages     deduplicated, exact-version package coordinates ready for {@code deps.dev} lookup
 * @param skipped      dependencies that could not be pinned without invoking a package manager
 */
public record ManifestParseResult(
        String manifestType,
        List<PackageRef> packages,
        List<SkippedEntry> skipped
) {
    /** Compact constructor ensuring immutable non-null lists. */
    public ManifestParseResult {
        packages = packages == null ? List.of() : List.copyOf(packages);
        skipped = skipped == null ? List.of() : List.copyOf(skipped);
    }
}
