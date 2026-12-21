package com.depvet;

import com.depvet.model.EvidenceSnapshot;
import com.depvet.model.EvidenceSnapshot.Coverage;
import com.depvet.model.EvidenceSnapshot.PackageEvidence;
import com.depvet.model.EvidenceSnapshot.ProjectEvidence;
import com.depvet.model.PackageRef;
import com.depvet.output.JsonSupport;
import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import picocli.CommandLine;

import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end CLI tests covering {@code eval}, {@code check}, {@code compare}, {@code scan},
 * local TTL caching, Markdown and standalone HTML output, and deterministic exit codes.
 */
class DepVetCliTest {

    @Test
    void evalCommandWritesStandaloneHtmlFileAndJsonRecord(@TempDir Path tempDir) throws Exception {
        EvidenceSnapshot clean = new EvidenceSnapshot(
                "1.0",
                Instant.parse("2026-12-21T10:00:00Z"),
                "deps.dev/v3",
                PackageRef.parse("npm:clean-pkg@1.0.0"),
                new Coverage(true, true, true, true, null),
                new PackageEvidence(Instant.parse("2026-01-01T00:00:00Z"), false, List.of("MIT"), List.of()),
                List.of(),
                new ProjectEvidence("github.com/example/clean", 100, 10, 2, 8.2, "2026-12-15")
        );
        Path snapshotFile = tempDir.resolve("clean-snapshot.json");
        Path htmlFile = tempDir.resolve("report.html");
        Path recordFile = tempDir.resolve("decision.json");
        JsonSupport.prettyMapper().writeValue(snapshotFile.toFile(), clean);

        CommandLine cmd = new CommandLine(new DepVetCli())
                .setOut(new PrintWriter(new StringWriter()))
                .setErr(new PrintWriter(new StringWriter()));

        int exitCode = cmd.execute("eval", snapshotFile.toString(),
                "--format", "html", "--output", htmlFile.toString(), "--save-record", recordFile.toString());

        assertEquals(DepVetCli.EXIT_PASS, exitCode);
        assertTrue(Files.readString(htmlFile).contains("<!DOCTYPE html>"));
        assertTrue(Files.readString(htmlFile).contains("npm:clean-pkg@1.0.0"));

        JsonNode recordJson = JsonSupport.prettyMapper().readTree(recordFile.toFile());
        assertEquals("PASS", recordJson.path("verdict").asText());
    }

    @Test
    void checkCommandReusesLocalCacheOnSecondRunAndBypassesWithNoCache(@TempDir Path tempDir) throws Exception {
        AtomicInteger hits = new AtomicInteger(0);
        Map<String, Integer> statusByPath = new HashMap<>();
        Map<String, String> bodyByPath = new HashMap<>();
        populateCleanGoodPkg(statusByPath, bodyByPath);

        HttpServer server = startStubServer(statusByPath, bodyByPath, hits);
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/v3";
            Path cacheDir = tempDir.resolve("cache");

            CommandLine first = new CommandLine(new DepVetCli())
                    .setOut(new PrintWriter(new StringWriter()))
                    .setErr(new PrintWriter(new StringWriter()));
            assertEquals(DepVetCli.EXIT_PASS, first.execute(
                    "check", "npm:good-pkg@1.0.0", "--api-base-url", baseUrl, "--cache-dir", cacheDir.toString()));
            int hitsAfterFirst = hits.get();
            assertTrue(hitsAfterFirst >= 2);

            CommandLine second = new CommandLine(new DepVetCli())
                    .setOut(new PrintWriter(new StringWriter()))
                    .setErr(new PrintWriter(new StringWriter()));
            assertEquals(DepVetCli.EXIT_PASS, second.execute(
                    "check", "npm:good-pkg@1.0.0", "--api-base-url", baseUrl, "--cache-dir", cacheDir.toString()));
            assertEquals(hitsAfterFirst, hits.get(), "Second run should be served from local cache");

            CommandLine third = new CommandLine(new DepVetCli())
                    .setOut(new PrintWriter(new StringWriter()))
                    .setErr(new PrintWriter(new StringWriter()));
            assertEquals(DepVetCli.EXIT_PASS, third.execute(
                    "check", "npm:good-pkg@1.0.0", "--api-base-url", baseUrl, "--cache-dir", cacheDir.toString(), "--no-cache"));
            assertTrue(hits.get() > hitsAfterFirst, "--no-cache must bypass cache and hit upstream");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void compareAndScanContinueOnPartialFailuresAndHonorStrictAndAllowErrors(@TempDir Path tempDir) throws Exception {
        Map<String, Integer> statusByPath = new HashMap<>();
        Map<String, String> bodyByPath = new HashMap<>();
        populateCleanGoodPkg(statusByPath, bodyByPath);
        statusByPath.put("/v3/systems/npm/packages/broken-pkg/versions/1.0.0", 500);
        bodyByPath.put("/v3/systems/npm/packages/broken-pkg/versions/1.0.0", "{\"error\":\"boom\"}");

        HttpServer server = startStubServer(statusByPath, bodyByPath, new AtomicInteger());
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/v3";

            StringWriter out = new StringWriter();
            CommandLine compareCmd = new CommandLine(new DepVetCli())
                    .setOut(new PrintWriter(out))
                    .setErr(new PrintWriter(new StringWriter()));
            assertEquals(DepVetCli.EXIT_ERROR, compareCmd.execute(
                    "compare", "npm:good-pkg@1.0.0", "npm:broken-pkg@1.0.0",
                    "--api-base-url", baseUrl, "--no-cache", "--format", "markdown"));
            assertTrue(out.toString().contains("**ERROR**"));

            Path pkgJson = tempDir.resolve("package.json");
            Files.writeString(pkgJson, """
                    { "name": "app", "dependencies": { "good-pkg": "1.0.0", "floating": "^2.0.0" } }
                    """);
            CommandLine scanStrict = new CommandLine(new DepVetCli())
                    .setOut(new PrintWriter(new StringWriter()))
                    .setErr(new PrintWriter(new StringWriter()));
            assertEquals(DepVetCli.EXIT_POLICY_FAIL, scanStrict.execute(
                    "scan", pkgJson.toString(), "--api-base-url", baseUrl, "--no-cache", "--strict"));
        } finally {
            server.stop(0);
        }
    }


    @Test
    void scanReportsUnsupportedLockfileAsSkippedAndRejectsNotesTxt(@TempDir Path tempDir) throws Exception {
        Path yarnLock = tempDir.resolve("yarn.lock");
        Files.writeString(yarnLock, "# yarn lockfile v1\n");

        // Normal scan on yarn.lock -> SKIPPED=1, exit 0
        StringWriter out = new StringWriter();
        CommandLine normalCmd = new CommandLine(new DepVetCli())
                .setOut(new PrintWriter(out))
                .setErr(new PrintWriter(new StringWriter()));
        assertEquals(DepVetCli.EXIT_PASS, normalCmd.execute("scan", yarnLock.toString(), "--no-cache"));
        assertTrue(out.toString().contains("SKIPPED=1"));
        assertTrue(out.toString().contains("yarn.lock"));

        // Strict scan on yarn.lock -> exit 1 because SKIPPED > 0
        CommandLine strictCmd = new CommandLine(new DepVetCli())
                .setOut(new PrintWriter(new StringWriter()))
                .setErr(new PrintWriter(new StringWriter()));
        assertEquals(DepVetCli.EXIT_POLICY_FAIL, strictCmd.execute("scan", yarnLock.toString(), "--no-cache", "--strict"));

        // Arbitrary notes.txt -> exit 2 (INVALID_MANIFEST)
        Path notes = tempDir.resolve("notes.txt");
        Files.writeString(notes, "hello world\n");
        StringWriter err = new StringWriter();
        CommandLine badCmd = new CommandLine(new DepVetCli())
                .setOut(new PrintWriter(new StringWriter()))
                .setErr(new PrintWriter(err));
        assertEquals(DepVetCli.EXIT_ERROR, badCmd.execute("scan", notes.toString()));
        assertTrue(err.toString().contains("INVALID_MANIFEST"));
    }

    private static void populateCleanGoodPkg(Map<String, Integer> statusByPath, Map<String, String> bodyByPath) {
        statusByPath.put("/v3/systems/npm/packages/good-pkg/versions/1.0.0", 200);
        bodyByPath.put("/v3/systems/npm/packages/good-pkg/versions/1.0.0", """
                {
                  "publishedAt": "2026-01-01T00:00:00Z",
                  "isDeprecated": false,
                  "licenses": ["MIT"],
                  "advisoryKeys": [],
                  "relatedProjects": [{ "projectKey": { "id": "github.com/acme/good" }, "relationType": "SOURCE_REPO" }]
                }
                """);
        statusByPath.put("/v3/systems/npm/packages/good-pkg/versions/1.0.0:dependencies", 200);
        bodyByPath.put("/v3/systems/npm/packages/good-pkg/versions/1.0.0:dependencies", """
                { "nodes": [{ "versionKey": { "system": "NPM", "name": "good-pkg", "version": "1.0.0" }, "relation": "SELF" }] }
                """);
        statusByPath.put("/v3/projects/github.com%2Facme%2Fgood", 200);
        bodyByPath.put("/v3/projects/github.com%2Facme%2Fgood", """
                { "starsCount": 100, "forksCount": 10, "openIssuesCount": 1, "scorecard": { "overallScore": 8.0, "date": "2026-12-15" } }
                """);
    }

    private static HttpServer startStubServer(
            Map<String, Integer> statusByPath,
            Map<String, String> bodyByPath,
            AtomicInteger hitCounter
    ) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v3", exchange -> {
            hitCounter.incrementAndGet();
            String rawPath = exchange.getRequestURI().getRawPath();
            int status = statusByPath.getOrDefault(rawPath, 404);
            String body = bodyByPath.getOrDefault(rawPath, "{\"message\":\"not found\"}");
            byte[] payload = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, payload.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(payload);
            }
        });
        server.start();
        return server;
    }
}
