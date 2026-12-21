package com.depvet.client;

import com.depvet.model.DecisionRecord;
import com.depvet.model.EvidenceSnapshot;
import com.depvet.model.EvidenceSnapshot.AdvisoryEvidence;
import com.depvet.model.EvidenceSnapshot.Coverage;
import com.depvet.model.EvidenceSnapshot.PackageEvidence;
import com.depvet.model.EvidenceSnapshot.ProjectEvidence;
import com.depvet.model.EvidenceSnapshot.TransitivePackageEvidence;
import com.depvet.model.PackageRef;
import com.depvet.output.JsonSupport;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Read-only HTTP client for Google's {@code deps.dev} v3 API.
 *
 * <p>Uses Java 21's built-in {@link HttpClient} with zero external HTTP libraries and enforces the
 * locked v1/M2 error semantics:
 * <ul>
 *   <li>HTTP {@code 404} on package, graph, or project lookups becomes a {@link Coverage} gap ({@code UNKNOWN}).</li>
 *   <li>HTTP {@code 429}, {@code 5xx}, timeouts, or malformed JSON throw {@link UpstreamApiException} ({@code ERROR}).</li>
 *   <li>Advisory {@code cvss3Score <= 0} is normalized to {@code null} because {@code deps.dev} returns {@code 0}
 *       for unscored or CVSS v4-only advisories.</li>
 * </ul>
 */
public class DepsDevClient {

    /** Production base URL for Google's public deps.dev v3 API (no API key required). */
    public static final String DEFAULT_BASE_URL = "https://api.deps.dev/v3";

    /** Safety cap on unique transitive dependency version lookups per target to keep CLI latency bounded. */
    private static final int MAX_TRANSITIVE_LOOKUPS = 150;

    private final HttpClient httpClient;
    private final ObjectMapper mapper;
    private final String baseUrl;
    private final Clock clock;

    /**
     * Creates a client targeting the production {@code https://api.deps.dev/v3} endpoint.
     */
    public DepsDevClient() {
        this(DEFAULT_BASE_URL, Clock.systemUTC());
    }

    /**
     * Creates a client targeting a custom base URL and clock (primarily for local HTTP fixture testing).
     *
     * @param baseUrl base API URL without a trailing slash (e.g., {@code http://127.0.0.1:8080/v3})
     * @param clock   clock used to timestamp {@code collectedAt} on returned snapshots
     */
    public DepsDevClient(String baseUrl, Clock clock) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.clock = clock;
        this.mapper = JsonSupport.prettyMapper();
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(15))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
    }

    /**
     * Fetches all available evidence for a single package version and packages it into an {@link EvidenceSnapshot}.
     *
     * @param target exact package coordinate to inspect
     * @return immutable {@link EvidenceSnapshot} ready for offline policy evaluation
     * @throws UpstreamApiException if an upstream rate limit, server error, timeout, or JSON error occurs
     */
    public EvidenceSnapshot collect(PackageRef target) throws UpstreamApiException {
        Instant collectedAt = Instant.now(clock);
        Map<String, AdvisoryEvidence> advisoryCache = new HashMap<>();

        // Step 1: Fetch direct package version metadata (`GetVersion`).
        String versionUrl = buildVersionUrl(target.system(), target.name(), target.version());
        Optional<JsonNode> directNodeOpt = getJsonOrEmptyOn404(versionUrl);

        if (directNodeOpt.isEmpty()) {
            Coverage missingCoverage = new Coverage(false, false, false, false, "Target package not indexed");
            return new EvidenceSnapshot(
                    EvidenceSnapshot.CURRENT_SCHEMA_VERSION,
                    collectedAt,
                    "deps.dev/v3",
                    target,
                    missingCoverage,
                    null,
                    List.of(),
                    null
            );
        }

        JsonNode directJson = directNodeOpt.get();

        // Step 2: Parse direct package metadata, licenses, and advisories.
        Instant publishedAt = parseInstantOrNull(directJson.path("publishedAt").asText(null));
        boolean deprecated = directJson.path("isDeprecated").asBoolean(false);
        List<String> directLicenses = readStringArray(directJson.path("licenses"));
        List<AdvisoryEvidence> directAdvisories = fetchAdvisories(directJson.path("advisoryKeys"), advisoryCache);

        PackageEvidence directPackage = new PackageEvidence(
                publishedAt, deprecated, directLicenses, directAdvisories);

        // Step 3: Fetch resolved transitive dependency graph (`GetDependencies`).
        TransitiveResult transitiveResult = fetchTransitives(target, advisoryCache);

        // Step 4: Resolve linked source repository and OpenSSF Scorecard (`GetProject`) for direct package only.
        String linkedProjectId = extractPrimaryProjectId(directJson.path("relatedProjects"));
        boolean repoLinked = linkedProjectId != null;
        boolean scorecardAvailable = false;
        ProjectEvidence linkedProject = null;

        if (repoLinked) {
            ProjectResult projectResult = fetchProject(linkedProjectId);
            linkedProject = projectResult.project();
            scorecardAvailable = projectResult.scorecardAvailable();
        }

        // Step 5: Assemble final Coverage + EvidenceSnapshot record.
        Coverage coverage = new Coverage(
                true,
                transitiveResult.graphAvailable(),
                repoLinked,
                scorecardAvailable,
                transitiveResult.note()
        );

        return new EvidenceSnapshot(
                EvidenceSnapshot.CURRENT_SCHEMA_VERSION,
                collectedAt,
                "deps.dev/v3",
                target,
                coverage,
                directPackage,
                transitiveResult.packages(),
                linkedProject
        );
    }

    /** Fetches the resolved dependency graph and enriches unique transitive nodes with licenses and advisories. */
    private TransitiveResult fetchTransitives(
            PackageRef target,
            Map<String, AdvisoryEvidence> advisoryCache
    ) throws UpstreamApiException {
        String depsUrl = buildVersionUrl(target.system(), target.name(), target.version()) + ":dependencies";
        Optional<JsonNode> graphOpt = getJsonOrEmptyOn404(depsUrl);

        if (graphOpt.isEmpty()) {
            return new TransitiveResult(false, List.of(),
                    "deps.dev returned 404 (graph unavailable or version published after graph generation ended)");
        }

        JsonNode graphJson = graphOpt.get();
        String graphError = graphJson.path("error").asText("");
        if (!graphError.isBlank()) {
            return new TransitiveResult(false, List.of(), "deps.dev graph error: " + graphError);
        }

        JsonNode nodes = graphJson.path("nodes");
        if (!nodes.isArray() || nodes.isEmpty()) {
            return new TransitiveResult(false, List.of(), "deps.dev returned empty dependency graph");
        }

        List<TransitivePackageEvidence> results = new ArrayList<>();
        Set<String> seenKeys = new LinkedHashSet<>();
        boolean truncated = false;

        for (JsonNode node : nodes) {
            String relation = node.path("relation").asText("");
            if ("SELF".equalsIgnoreCase(relation)) {
                continue;
            }

            JsonNode vk = node.path("versionKey");
            String depSystem = vk.path("system").asText("").toLowerCase(Locale.ROOT);
            String depName = vk.path("name").asText("");
            String depVersion = vk.path("version").asText("");
            if (depSystem.isEmpty() || depName.isEmpty() || depVersion.isEmpty()) {
                continue;
            }

            String uniqueKey = depSystem + ":" + depName + "@" + depVersion;
            if (!seenKeys.add(uniqueKey)) {
                continue;
            }
            if (seenKeys.size() > MAX_TRANSITIVE_LOOKUPS) {
                truncated = true;
                break;
            }

            String depVersionUrl = buildVersionUrl(depSystem, depName, depVersion);
            Optional<JsonNode> depJsonOpt = getJsonOrEmptyOn404(depVersionUrl);
            if (depJsonOpt.isEmpty()) {
                results.add(new TransitivePackageEvidence(
                        depSystem, depName, depVersion, relation, false, List.of(), List.of()));
            } else {
                JsonNode depJson = depJsonOpt.get();
                List<String> licenses = readStringArray(depJson.path("licenses"));
                List<AdvisoryEvidence> advisories = fetchAdvisories(depJson.path("advisoryKeys"), advisoryCache);
                results.add(new TransitivePackageEvidence(
                        depSystem, depName, depVersion, relation, true, licenses, advisories));
            }
        }

        if (truncated) {
            return new TransitiveResult(false, results,
                    "Dependency graph exceeded lookup cap of " + MAX_TRANSITIVE_LOOKUPS + " unique nodes");
        }
        return new TransitiveResult(true, results, null);
    }

    /** Fetches advisory details for every ID listed in {@code advisoryKeys}, reusing the per-run cache. */
    private List<AdvisoryEvidence> fetchAdvisories(
            JsonNode advisoryKeysNode,
            Map<String, AdvisoryEvidence> cache
    ) throws UpstreamApiException {
        if (!advisoryKeysNode.isArray() || advisoryKeysNode.isEmpty()) {
            return List.of();
        }

        List<AdvisoryEvidence> advisories = new ArrayList<>();
        for (JsonNode keyNode : advisoryKeysNode) {
            String id = keyNode.path("id").asText("");
            if (id.isBlank()) {
                continue;
            }
            AdvisoryEvidence cached = cache.get(id);
            if (cached != null) {
                advisories.add(cached);
                continue;
            }

            String advUrl = baseUrl + "/advisories/" + encodeSegment(id);
            Optional<JsonNode> advJsonOpt = getJsonOrEmptyOn404(advUrl);
            AdvisoryEvidence evidence;

            if (advJsonOpt.isEmpty()) {
                evidence = new AdvisoryEvidence(
                        id,
                        List.of(),
                        "Advisory details unavailable in deps.dev (HTTP 404; may be withdrawn)",
                        null,
                        "https://osv.dev/vulnerability/" + encodeSegment(id)
                );
            } else {
                JsonNode advJson = advJsonOpt.get();
                List<String> aliases = readStringArray(advJson.path("aliases"));
                String title = advJson.path("title").asText("");
                String url = advJson.path("url").asText("https://osv.dev/vulnerability/" + encodeSegment(id));

                // Normalize cvss3Score <= 0 to null so CVSS v4-only or unscored advisories evaluate as UNKNOWN.
                Double cvss3Score = null;
                JsonNode scoreNode = advJson.path("cvss3Score");
                if (scoreNode.isNumber() && scoreNode.asDouble() > 0.0) {
                    cvss3Score = scoreNode.asDouble();
                }

                evidence = new AdvisoryEvidence(id, aliases, title, cvss3Score, url);
            }

            cache.put(id, evidence);
            advisories.add(evidence);
        }
        return advisories;
    }

    /** Fetches repository metadata and OpenSSF Scorecard data for a linked project ID. */
    private ProjectResult fetchProject(String projectId) throws UpstreamApiException {
        String projectUrl = baseUrl + "/projects/" + encodeSegment(projectId);
        Optional<JsonNode> projectOpt = getJsonOrEmptyOn404(projectUrl);

        if (projectOpt.isEmpty()) {
            return new ProjectResult(new ProjectEvidence(projectId, 0, 0, 0, null, null), false);
        }

        JsonNode json = projectOpt.get();
        int stars = json.path("starsCount").asInt(0);
        int forks = json.path("forksCount").asInt(0);
        int openIssues = json.path("openIssuesCount").asInt(0);

        JsonNode scorecardNode = json.path("scorecard");
        Double overallScore = null;
        String scorecardDate = null;
        boolean hasScorecard = false;

        if (scorecardNode.isObject() && scorecardNode.path("overallScore").isNumber()) {
            overallScore = scorecardNode.path("overallScore").asDouble();
            scorecardDate = scorecardNode.path("date").asText(null);
            hasScorecard = true;
        }

        return new ProjectResult(
                new ProjectEvidence(projectId, stars, forks, openIssues, overallScore, scorecardDate),
                hasScorecard
        );
    }

    /** Executes HTTP GET and parses JSON, returning empty on 404 and throwing on 429/5xx/network errors. */
    private Optional<JsonNode> getJsonOrEmptyOn404(String url) throws UpstreamApiException {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .timeout(Duration.ofSeconds(20))
                .header("Accept", "application/json")
                .header("User-Agent", "depvet-cli/" + DecisionRecord.TOOL_VERSION)
                .GET()
                .build();

        HttpResponse<String> response;
        try {
            response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new UpstreamApiException("HTTP request interrupted while calling deps.dev", e);
        } catch (IOException e) {
            throw new UpstreamApiException("Network error calling deps.dev (" + url + "): " + e.getMessage(), e);
        }

        int status = response.statusCode();
        if (status == 200) {
            try {
                return Optional.of(mapper.readTree(response.body()));
            } catch (IOException e) {
                throw new UpstreamApiException("Invalid JSON returned by deps.dev (" + url + ")", e);
            }
        }
        if (status == 404) {
            return Optional.empty();
        }
        if (status == 429) {
            String retryAfter = response.headers().firstValue("Retry-After").orElse("unspecified");
            throw new UpstreamApiException(
                    "Rate limited by deps.dev (HTTP 429, Retry-After: " + retryAfter + ")", 429);
        }
        throw new UpstreamApiException(
                "Upstream deps.dev error (HTTP " + status + ") for " + url, status);
    }

    /** Builds a percent-encoded {@code GetVersion} URL for any ecosystem, package name, and version. */
    private String buildVersionUrl(String system, String name, String version) {
        return baseUrl + "/systems/" + encodeSegment(system)
                + "/packages/" + encodeSegment(name)
                + "/versions/" + encodeSegment(version);
    }

    /** Percent-encodes a single URI path segment (replacing form {@code +} with {@code %20}). */
    static String encodeSegment(String segment) {
        return URLEncoder.encode(segment, StandardCharsets.UTF_8).replace("+", "%20");
    }

    /** Picks the {@code SOURCE_REPO} entry from {@code relatedProjects}, or falls back to the first project ID. */
    private static String extractPrimaryProjectId(JsonNode relatedProjectsNode) {
        if (!relatedProjectsNode.isArray() || relatedProjectsNode.isEmpty()) {
            return null;
        }
        String fallback = null;
        for (JsonNode entry : relatedProjectsNode) {
            String id = entry.path("projectKey").path("id").asText(null);
            if (id == null || id.isBlank()) {
                continue;
            }
            if ("SOURCE_REPO".equalsIgnoreCase(entry.path("relationType").asText(""))) {
                return id;
            }
            if (fallback == null) {
                fallback = id;
            }
        }
        return fallback;
    }

    /** Reads a JSON array of strings into an immutable Java {@link List}. */
    private static List<String> readStringArray(JsonNode arrayNode) {
        if (!arrayNode.isArray() || arrayNode.isEmpty()) {
            return List.of();
        }
        List<String> values = new ArrayList<>();
        for (JsonNode item : arrayNode) {
            String text = item.asText("");
            if (!text.isBlank()) {
                values.add(text);
            }
        }
        return List.copyOf(values);
    }

    /** Safely parses an ISO-8601 timestamp string into an {@link Instant}, returning {@code null} if invalid. */
    private static Instant parseInstantOrNull(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(raw);
        } catch (DateTimeParseException ignored) {
            return null;
        }
    }

    /** Internal holder returning transitive graph status + entries. */
    private record TransitiveResult(
            boolean graphAvailable,
            List<TransitivePackageEvidence> packages,
            String note
    ) {}

    /** Internal holder returning project details + scorecard availability. */
    private record ProjectResult(ProjectEvidence project, boolean scorecardAvailable) {}
}
