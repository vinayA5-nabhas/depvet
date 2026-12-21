package com.depvet;

import com.depvet.client.DepsDevClient;
import com.depvet.client.UpstreamApiException;
import com.depvet.model.EvidenceSnapshot;
import com.depvet.model.PackageRef;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Deterministic HTTP-fixture tests for {@link DepsDevClient} using the JDK's built-in {@link HttpServer}.
 */
class DepsDevClientTest {

    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.parse("2026-12-21T12:00:00Z"), ZoneOffset.UTC);

    private HttpServer server;
    private final Map<String, StubResponse> routes = new HashMap<>();
    private DepsDevClient client;

    private record StubResponse(int status, String body) {}

    @BeforeEach
    void startLocalServer() throws IOException {
        routes.clear();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v3", this::handleRequest);
        server.start();

        String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/v3";
        client = new DepsDevClient(baseUrl, FIXED_CLOCK);
    }

    @AfterEach
    void stopLocalServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    private void handleRequest(HttpExchange exchange) throws IOException {
        String rawPath = exchange.getRequestURI().getRawPath();
        StubResponse stub = routes.getOrDefault(rawPath, new StubResponse(404, "{\"message\":\"not found\"}"));

        byte[] payload = stub.body().getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(stub.status(), payload.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(payload);
        }
    }

    @Test
    void collectsDirectTransitiveAdvisoriesAndScorecardSuccessfully() throws Exception {
        routes.put("/v3/systems/npm/packages/%40acme%2Fsdk/versions/1.0.0", new StubResponse(200, """
                {
                  "publishedAt": "2026-06-01T00:00:00Z",
                  "isDeprecated": false,
                  "licenses": ["MIT"],
                  "advisoryKeys": [],
                  "relatedProjects": [
                    { "projectKey": { "id": "github.com/acme/sdk" }, "relationType": "SOURCE_REPO" }
                  ]
                }
                """));

        routes.put("/v3/systems/npm/packages/%40acme%2Fsdk/versions/1.0.0:dependencies", new StubResponse(200, """
                {
                  "nodes": [
                    { "versionKey": { "system": "NPM", "name": "@acme/sdk", "version": "1.0.0" }, "relation": "SELF" },
                    { "versionKey": { "system": "NPM", "name": "helper-lib", "version": "2.1.0" }, "relation": "DIRECT" }
                  ]
                }
                """));

        routes.put("/v3/systems/npm/packages/helper-lib/versions/2.1.0", new StubResponse(200, """
                {
                  "licenses": ["Apache-2.0"],
                  "advisoryKeys": [ { "id": "GHSA-test-0001" } ]
                }
                """));

        routes.put("/v3/advisories/GHSA-test-0001", new StubResponse(200, """
                {
                  "advisoryKey": { "id": "GHSA-test-0001" },
                  "aliases": ["CVE-2026-99999"],
                  "title": "CVSS v4 only advisory",
                  "cvss3Score": 0,
                  "url": "https://osv.dev/vulnerability/GHSA-test-0001"
                }
                """));

        routes.put("/v3/projects/github.com%2Facme%2Fsdk", new StubResponse(200, """
                {
                  "starsCount": 420,
                  "forksCount": 35,
                  "openIssuesCount": 6,
                  "scorecard": { "overallScore": 7.8, "date": "2026-12-15" }
                }
                """));

        EvidenceSnapshot snapshot = client.collect(PackageRef.parse("npm:@acme/sdk@1.0.0"));

        assertTrue(snapshot.coverage().packageIndexed());
        assertTrue(snapshot.coverage().transitiveGraphAvailable());
        assertTrue(snapshot.coverage().repoLinked());
        assertTrue(snapshot.coverage().scorecardAvailable());
        assertEquals(1, snapshot.transitivePackages().size());
        assertNull(snapshot.transitivePackages().get(0).advisories().get(0).cvss3Score());
        assertEquals(7.8, snapshot.linkedProject().scorecardOverallScore());
    }

    @Test
    void http404OnTargetPackageMapsToCoverageFalseNotException() throws Exception {
        EvidenceSnapshot snapshot = client.collect(PackageRef.parse("npm:does-not-exist@9.9.9"));
        assertFalse(snapshot.coverage().packageIndexed());
        assertNull(snapshot.directPackage());
    }

    @Test
    void http429RateLimitThrowsUpstreamApiException() {
        routes.put("/v3/systems/npm/packages/rate-limited/versions/1.0.0",
                new StubResponse(429, "{\"message\":\"rate limit exceeded\"}"));

        UpstreamApiException ex = assertThrows(UpstreamApiException.class,
                () -> client.collect(PackageRef.parse("npm:rate-limited@1.0.0")));
        assertEquals(429, ex.getStatusCode());
    }
}
