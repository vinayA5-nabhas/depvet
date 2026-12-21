package com.depvet;

import com.depvet.cache.SnapshotCache;
import com.depvet.client.DepsDevClient;
import com.depvet.client.UpstreamApiException;
import com.depvet.engine.PolicyEvaluator;
import com.depvet.engine.SchemaMismatchException;
import com.depvet.manifest.ManifestParseResult;
import com.depvet.manifest.ManifestParser;
import com.depvet.model.BatchReport;
import com.depvet.model.BatchReport.BatchItem;
import com.depvet.model.BatchReport.Mode;
import com.depvet.model.DecisionRecord;
import com.depvet.model.DecisionRecord.Verdict;
import com.depvet.model.EvidenceSnapshot;
import com.depvet.model.PackageRef;
import com.depvet.model.PolicyConfig;
import com.depvet.model.WaiverConfig;
import com.depvet.output.HtmlRenderer;
import com.depvet.output.JsonSupport;
import com.depvet.output.MarkdownRenderer;
import com.depvet.output.TerminalRenderer;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;

/**
 * Main Picocli entry point for the {@code depvet} pre-adoption dependency vetting CLI (Milestone 3).
 *
 * <p>Provides four subcommands with optional local TTL snapshot caching and four output formats
 * ({@code text}, {@code json}, {@code markdown}, {@code html}):
 * <ul>
 *   <li>{@code depvet check ECOSYSTEM:NAME@VERSION} — vets a single package version.</li>
 *   <li>{@code depvet eval SNAPSHOT_JSON} — replays a saved {@link EvidenceSnapshot} purely offline.</li>
 *   <li>{@code depvet compare PKG_A PKG_B ...} — compares 2+ candidate packages side-by-side.</li>
 *   <li>{@code depvet scan MANIFEST_FILE} — read-only batch scan of {@code pom.xml}, {@code package.json},
 *       {@code package-lock.json}, {@code requirements.txt}, or {@code go.mod}.</li>
 * </ul>
 */
@Command(
        name = "depvet",
        mixinStandardHelpOptions = true,
        version = "depvet " + DecisionRecord.TOOL_VERSION,
        description = "Pre-adoption open-source dependency vetting CLI backed by Google deps.dev v3.",
        subcommands = {
                DepVetCli.CheckCommand.class,
                DepVetCli.EvalCommand.class,
                DepVetCli.CompareCommand.class,
                DepVetCli.ScanCommand.class
        }
)
public class DepVetCli implements Runnable {

    /** Exit code for passing runs (or warnings without {@code --strict}). */
    public static final int EXIT_PASS = 0;

    /** Exit code for policy failures (including expired waivers, or warnings under {@code --strict}). */
    public static final int EXIT_POLICY_FAIL = 1;

    /** Exit code for runtime/API errors, invalid CLI arguments, bad manifests, or schema mismatches. */
    public static final int EXIT_ERROR = 2;

    @Spec
    CommandSpec spec;

    /** Creates the root {@link DepVetCli} command instance. */
    public DepVetCli() {}

    /**
     * Application entry point invoked by the JVM.
     * Flushes Picocli stdout and stderr writers explicitly before {@link System#exit(int)}.
     *
     * @param args command-line arguments passed by the user
     */
    public static void main(String[] args) {
        CommandLine cmd = new CommandLine(new DepVetCli());
        int exitCode = cmd.execute(args);
        cmd.getOut().flush();
        cmd.getErr().flush();
        System.exit(exitCode);
    }

    /** Prints CLI usage help when {@code depvet} is invoked without a subcommand. */
    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
        spec.commandLine().getOut().flush();
    }

    /** Output formats supported across {@code check}, {@code eval}, {@code compare}, and {@code scan}. */
    public enum OutputFormat {
        /** Sanitized human-readable console report. */
        text,
        /** Machine-readable JSON artifact. */
        json,
        /** GitHub-flavored Markdown report for PR comments and architecture RFCs. */
        markdown,
        /** Standalone, zero-dependency HTML5 report for browser review and CI artifacts. */
        html
    }

    /** Subcommand {@code depvet check}: fetches (or reads cached) evidence for one package and evaluates policy. */
    @Command(
            name = "check",
            mixinStandardHelpOptions = true,
            description = "Fetch evidence from deps.dev v3 for ECOSYSTEM:NAME@VERSION and evaluate policy."
    )
    public static class CheckCommand implements Callable<Integer> {

        @Spec
        CommandSpec spec;

        @Parameters(index = "0", description = "Exact package coordinate: ECOSYSTEM:NAME@VERSION")
        String rawTarget;

        @Option(names = {"-p", "--policy"}, description = "Optional YAML policy file path.")
        Path policyPath;

        @Option(names = {"-w", "--waivers"}, description = "Optional YAML waivers file (defaults to .vet/waivers.yaml if present).")
        Path waiversPath;

        @Option(names = {"-f", "--format"}, defaultValue = "text", description = "Output format: text, json, markdown, or html (default: ${DEFAULT-VALUE}).")
        OutputFormat format;

        @Option(names = {"-o", "--output"}, description = "Optional file path to write the rendered report (prints to stdout if omitted).")
        Path outputPath;

        @Option(names = {"--save-snapshot"}, description = "Save EvidenceSnapshot JSON for later offline replay.")
        Path saveSnapshotPath;

        @Option(names = {"--save-record"}, description = "Save DecisionRecord JSON for PR/ticket audit trails.")
        Path saveRecordPath;

        @Option(names = {"--strict"}, description = "Promote WARN verdicts to exit code 1.")
        boolean strict;

        @Option(names = {"--allow-errors"}, description = "Fail-open override: exit 0 on upstream API errors.")
        boolean allowErrors;

        @Option(names = {"--no-cache"}, description = "Bypass the local TTL snapshot cache and force a live deps.dev fetch.")
        boolean noCache;

        @Option(names = {"--cache-dir"}, description = "Custom local snapshot cache directory (default: ~/.depvet/cache).")
        Path cacheDir;

        @Option(names = {"--cache-ttl-hours"}, defaultValue = "6", description = "Local snapshot cache TTL in hours (default: ${DEFAULT-VALUE}).")
        long cacheTtlHours;

        @Option(names = {"--api-base-url"}, defaultValue = DepsDevClient.DEFAULT_BASE_URL, hidden = true,
                description = "Override deps.dev API base URL (used for testing or proxies).")
        String apiBaseUrl;

        /** Creates a {@link CheckCommand} instance populated by Picocli. */
        public CheckCommand() {}

        @Override
        public Integer call() {
            PrintWriter out = spec.commandLine().getOut();
            PrintWriter err = spec.commandLine().getErr();

            PackageRef target;
            try {
                target = PackageRef.parse(rawTarget);
            } catch (IllegalArgumentException e) {
                err.println("ERROR [INVALID_TARGET]: " + e.getMessage());
                return EXIT_ERROR;
            }

            PolicyConfig policy;
            WaiverConfig waivers;
            try {
                policy = loadPolicy(policyPath);
                waivers = WaiverConfig.loadDefaultOrExplicit(waiversPath);
            } catch (IOException | IllegalArgumentException e) {
                err.println("ERROR [INVALID_CONFIG]: " + e.getMessage());
                return EXIT_ERROR;
            }

            EvidenceSnapshot snapshot;
            try {
                DepsDevClient client = new DepsDevClient(apiBaseUrl, Clock.systemUTC());
                SnapshotCache cache = buildCache(noCache, cacheDir, cacheTtlHours);
                snapshot = collectWithCache(client, cache, target, err);
            } catch (UpstreamApiException e) {
                err.println("ERROR [UPSTREAM_API]: " + e.getMessage());
                return allowErrors ? EXIT_PASS : EXIT_ERROR;
            }

            if (saveSnapshotPath != null) {
                try {
                    writeJsonFile(saveSnapshotPath, snapshot);
                } catch (IOException e) {
                    err.println("ERROR [IO]: Failed to save snapshot to " + saveSnapshotPath + ": " + e.getMessage());
                    return EXIT_ERROR;
                }
            }

            return evaluateAndRenderSingle(snapshot, policy, waivers, format, outputPath, saveRecordPath, strict, out, err);
        }
    }

    /** Subcommand {@code depvet eval}: evaluates a saved {@link EvidenceSnapshot} JSON purely offline. */
    @Command(
            name = "eval",
            mixinStandardHelpOptions = true,
            description = "Evaluate a saved EvidenceSnapshot JSON file purely offline (zero network calls)."
    )
    public static class EvalCommand implements Callable<Integer> {

        @Spec
        CommandSpec spec;

        @Parameters(index = "0", description = "Path to a saved EvidenceSnapshot JSON file.")
        Path snapshotPath;

        @Option(names = {"-p", "--policy"}, description = "Optional YAML policy file path.")
        Path policyPath;

        @Option(names = {"-w", "--waivers"}, description = "Optional YAML waivers file (defaults to .vet/waivers.yaml if present).")
        Path waiversPath;

        @Option(names = {"-f", "--format"}, defaultValue = "text", description = "Output format: text, json, markdown, or html (default: ${DEFAULT-VALUE}).")
        OutputFormat format;

        @Option(names = {"-o", "--output"}, description = "Optional file path to write the rendered report (prints to stdout if omitted).")
        Path outputPath;

        @Option(names = {"--save-record"}, description = "Save DecisionRecord JSON to this file.")
        Path saveRecordPath;

        @Option(names = {"--strict"}, description = "Promote WARN verdicts to exit code 1.")
        boolean strict;

        /** Creates an {@link EvalCommand} instance populated by Picocli. */
        public EvalCommand() {}

        @Override
        public Integer call() {
            PrintWriter out = spec.commandLine().getOut();
            PrintWriter err = spec.commandLine().getErr();

            EvidenceSnapshot snapshot;
            try {
                if (!Files.isRegularFile(snapshotPath)) {
                    err.println("ERROR [SNAPSHOT_NOT_FOUND]: File does not exist: " + snapshotPath);
                    return EXIT_ERROR;
                }
                snapshot = JsonSupport.prettyMapper().readValue(snapshotPath.toFile(), EvidenceSnapshot.class);
            } catch (IOException e) {
                err.println("ERROR [INVALID_SNAPSHOT]: Failed to parse snapshot JSON: " + e.getMessage());
                return EXIT_ERROR;
            }

            PolicyConfig policy;
            WaiverConfig waivers;
            try {
                policy = loadPolicy(policyPath);
                waivers = WaiverConfig.loadDefaultOrExplicit(waiversPath);
            } catch (IOException | IllegalArgumentException e) {
                err.println("ERROR [INVALID_CONFIG]: " + e.getMessage());
                return EXIT_ERROR;
            }

            return evaluateAndRenderSingle(snapshot, policy, waivers, format, outputPath, saveRecordPath, strict, out, err);
        }
    }

    /** Subcommand {@code depvet compare}: side-by-side evaluation of two or more candidate libraries. */
    @Command(
            name = "compare",
            mixinStandardHelpOptions = true,
            description = "Compare two or more candidate packages side-by-side (ECOSYSTEM:NAME@VERSION ...)."
    )
    public static class CompareCommand implements Callable<Integer> {

        @Spec
        CommandSpec spec;

        @Parameters(arity = "2..*", description = "Two or more exact package coordinates: ECOSYSTEM:NAME@VERSION")
        List<String> rawTargets;

        @Option(names = {"-p", "--policy"}, description = "Optional YAML policy file path.")
        Path policyPath;

        @Option(names = {"-w", "--waivers"}, description = "Optional YAML waivers file (defaults to .vet/waivers.yaml if present).")
        Path waiversPath;

        @Option(names = {"-f", "--format"}, defaultValue = "text", description = "Output format: text, json, markdown, or html (default: ${DEFAULT-VALUE}).")
        OutputFormat format;

        @Option(names = {"-o", "--output"}, description = "Optional file path to write the rendered report (prints to stdout if omitted).")
        Path outputPath;

        @Option(names = {"--save-report"}, description = "Save full BatchReport JSON to this file.")
        Path saveReportPath;

        @Option(names = {"--strict"}, description = "Promote WARN verdicts to exit code 1.")
        boolean strict;

        @Option(names = {"--allow-errors"}, description = "Fail-open override: do not exit 2 on per-target upstream errors.")
        boolean allowErrors;

        @Option(names = {"--no-cache"}, description = "Bypass the local TTL snapshot cache.")
        boolean noCache;

        @Option(names = {"--cache-dir"}, description = "Custom local snapshot cache directory.")
        Path cacheDir;

        @Option(names = {"--cache-ttl-hours"}, defaultValue = "6", description = "Local snapshot cache TTL in hours (default: ${DEFAULT-VALUE}).")
        long cacheTtlHours;

        @Option(names = {"--api-base-url"}, defaultValue = DepsDevClient.DEFAULT_BASE_URL, hidden = true,
                description = "Override deps.dev API base URL (used for testing or proxies).")
        String apiBaseUrl;

        /** Creates a {@link CompareCommand} instance populated by Picocli. */
        public CompareCommand() {}

        @Override
        public Integer call() {
            PrintWriter out = spec.commandLine().getOut();
            PrintWriter err = spec.commandLine().getErr();

            PolicyConfig policy;
            WaiverConfig waivers;
            try {
                policy = loadPolicy(policyPath);
                waivers = WaiverConfig.loadDefaultOrExplicit(waiversPath);
            } catch (IOException | IllegalArgumentException e) {
                err.println("ERROR [INVALID_CONFIG]: " + e.getMessage());
                return EXIT_ERROR;
            }

            DepsDevClient client = new DepsDevClient(apiBaseUrl, Clock.systemUTC());
            SnapshotCache cache = buildCache(noCache, cacheDir, cacheTtlHours);
            PolicyEvaluator evaluator = new PolicyEvaluator();
            List<BatchItem> items = new ArrayList<>();

            for (String raw : rawTargets) {
                try {
                    PackageRef ref = PackageRef.parse(raw);
                    EvidenceSnapshot snapshot = collectWithCache(client, cache, ref, err);
                    DecisionRecord record = evaluator.evaluate(snapshot, policy, waivers, Clock.systemUTC());
                    items.add(new BatchItem(ref.canonicalId(), record, null));
                } catch (IllegalArgumentException | UpstreamApiException | SchemaMismatchException e) {
                    items.add(new BatchItem(raw, null, e.getMessage()));
                }
            }

            BatchReport report = BatchReport.of(
                    Mode.COMPARE, null, policy.policyVersion(), Instant.now(), items, List.of());
            return renderAndExitBatch(report, format, outputPath, saveReportPath, strict, allowErrors, out, err);
        }
    }

    /** Subcommand {@code depvet scan}: read-only batch vetting of project manifest files. */
    @Command(
            name = "scan",
            mixinStandardHelpOptions = true,
            description = "Read-only batch scan of pom.xml, package.json, package-lock.json, requirements.txt, or go.mod."
    )
    public static class ScanCommand implements Callable<Integer> {

        @Spec
        CommandSpec spec;

        @Parameters(index = "0", description = "Path to pom.xml, package.json, package-lock.json, requirements.txt, or go.mod.")
        Path manifestPath;

        @Option(names = {"--include-dev"}, description = "Include Maven test-scoped, npm devDependencies, and Go // indirect entries.")
        boolean includeDev;

        @Option(names = {"-p", "--policy"}, description = "Optional YAML policy file path.")
        Path policyPath;

        @Option(names = {"-w", "--waivers"}, description = "Optional YAML waivers file (defaults to .vet/waivers.yaml if present).")
        Path waiversPath;

        @Option(names = {"-f", "--format"}, defaultValue = "text", description = "Output format: text, json, markdown, or html (default: ${DEFAULT-VALUE}).")
        OutputFormat format;

        @Option(names = {"-o", "--output"}, description = "Optional file path to write the rendered report (prints to stdout if omitted).")
        Path outputPath;

        @Option(names = {"--save-report"}, description = "Save full BatchReport JSON to this file.")
        Path saveReportPath;

        @Option(names = {"--strict"}, description = "Promote WARN verdicts or skipped unpinned entries to exit code 1.")
        boolean strict;

        @Option(names = {"--allow-errors"}, description = "Fail-open override: do not exit 2 on per-target upstream errors.")
        boolean allowErrors;

        @Option(names = {"--no-cache"}, description = "Bypass the local TTL snapshot cache.")
        boolean noCache;

        @Option(names = {"--cache-dir"}, description = "Custom local snapshot cache directory.")
        Path cacheDir;

        @Option(names = {"--cache-ttl-hours"}, defaultValue = "6", description = "Local snapshot cache TTL in hours (default: ${DEFAULT-VALUE}).")
        long cacheTtlHours;

        @Option(names = {"--api-base-url"}, defaultValue = DepsDevClient.DEFAULT_BASE_URL, hidden = true,
                description = "Override deps.dev API base URL (used for testing or proxies).")
        String apiBaseUrl;

        /** Creates a {@link ScanCommand} instance populated by Picocli. */
        public ScanCommand() {}

        @Override
        public Integer call() {
            PrintWriter out = spec.commandLine().getOut();
            PrintWriter err = spec.commandLine().getErr();

            ManifestParseResult parsed;
            try {
                parsed = new ManifestParser().parse(manifestPath, includeDev);
            } catch (IOException | IllegalArgumentException e) {
                err.println("ERROR [INVALID_MANIFEST]: " + e.getMessage());
                return EXIT_ERROR;
            }

            PolicyConfig policy;
            WaiverConfig waivers;
            try {
                policy = loadPolicy(policyPath);
                waivers = WaiverConfig.loadDefaultOrExplicit(waiversPath);
            } catch (IOException | IllegalArgumentException e) {
                err.println("ERROR [INVALID_CONFIG]: " + e.getMessage());
                return EXIT_ERROR;
            }

            DepsDevClient client = new DepsDevClient(apiBaseUrl, Clock.systemUTC());
            SnapshotCache cache = buildCache(noCache, cacheDir, cacheTtlHours);
            PolicyEvaluator evaluator = new PolicyEvaluator();
            List<BatchItem> items = new ArrayList<>();

            for (PackageRef ref : parsed.packages()) {
                try {
                    EvidenceSnapshot snapshot = collectWithCache(client, cache, ref, err);
                    DecisionRecord record = evaluator.evaluate(snapshot, policy, waivers, Clock.systemUTC());
                    items.add(new BatchItem(ref.canonicalId(), record, null));
                } catch (UpstreamApiException | SchemaMismatchException e) {
                    items.add(new BatchItem(ref.canonicalId(), null, e.getMessage()));
                }
            }

            BatchReport report = BatchReport.of(
                    Mode.SCAN,
                    manifestPath.toString(),
                    policy.policyVersion(),
                    Instant.now(),
                    items,
                    parsed.skipped()
            );
            return renderAndExitBatch(report, format, outputPath, saveReportPath, strict, allowErrors, out, err);
        }
    }

    /** Constructs a {@link SnapshotCache} unless caching was disabled via {@code --no-cache} or non-positive TTL. */
    private static SnapshotCache buildCache(boolean noCache, Path cacheDir, long ttlHours) {
        if (noCache || ttlHours <= 0) {
            return null;
        }
        Path resolvedDir = cacheDir != null ? cacheDir : SnapshotCache.defaultCacheDir();
        return new SnapshotCache(resolvedDir, Duration.ofHours(ttlHours), Clock.systemUTC());
    }

    /** Returns a fresh cached snapshot if available, otherwise fetches live and updates the local cache. */
    private static EvidenceSnapshot collectWithCache(
            DepsDevClient client,
            SnapshotCache cache,
            PackageRef target,
            PrintWriter err
    ) throws UpstreamApiException {
        if (cache != null) {
            Optional<EvidenceSnapshot> hit = cache.get(target);
            if (hit.isPresent()) {
                return hit.get();
            }
        }
        EvidenceSnapshot live = client.collect(target);
        if (cache != null) {
            try {
                cache.put(live);
            } catch (IOException e) {
                err.println("WARN [CACHE]: Could not write cache entry: " + e.getMessage());
            }
        }
        return live;
    }

    /** Evaluates one snapshot, persists optional JSON/rendered files, prints output, and returns the exit code. */
    private static int evaluateAndRenderSingle(
            EvidenceSnapshot snapshot,
            PolicyConfig policy,
            WaiverConfig waivers,
            OutputFormat format,
            Path outputPath,
            Path saveRecordPath,
            boolean strict,
            PrintWriter out,
            PrintWriter err
    ) {
        DecisionRecord record;
        try {
            record = new PolicyEvaluator().evaluate(snapshot, policy, waivers, Clock.systemUTC());
        } catch (SchemaMismatchException e) {
            err.println("ERROR [SCHEMA_MISMATCH]: " + e.getMessage());
            return EXIT_ERROR;
        }

        if (saveRecordPath != null) {
            try {
                writeJsonFile(saveRecordPath, record);
            } catch (IOException e) {
                err.println("ERROR [IO]: Failed to save decision record to " + saveRecordPath + ": " + e.getMessage());
                return EXIT_ERROR;
            }
        }

        String rendered;
        try {
            rendered = switch (format) {
                case json -> JsonSupport.prettyMapper().writeValueAsString(record) + "\n";
                case markdown -> MarkdownRenderer.render(record);
                case html -> HtmlRenderer.render(record);
                case text -> TerminalRenderer.render(record);
            };
        } catch (IOException e) {
            err.println("ERROR [SERIALIZATION]: Failed to serialize DecisionRecord: " + e.getMessage());
            return EXIT_ERROR;
        }

        if (!emitRenderedOutput(rendered, outputPath, out, err)) {
            return EXIT_ERROR;
        }
        return mapVerdictToExitCode(record.verdict(), strict);
    }

    /** Renders a {@link BatchReport}, persists optional JSON/rendered files, and returns the locked exit code. */
    private static int renderAndExitBatch(
            BatchReport report,
            OutputFormat format,
            Path outputPath,
            Path saveReportPath,
            boolean strict,
            boolean allowErrors,
            PrintWriter out,
            PrintWriter err
    ) {
        if (saveReportPath != null) {
            try {
                writeJsonFile(saveReportPath, report);
            } catch (IOException e) {
                err.println("ERROR [IO]: Failed to save batch report to " + saveReportPath + ": " + e.getMessage());
                return EXIT_ERROR;
            }
        }

        String rendered;
        try {
            rendered = switch (format) {
                case json -> JsonSupport.prettyMapper().writeValueAsString(report) + "\n";
                case markdown -> MarkdownRenderer.renderBatch(report);
                case html -> HtmlRenderer.renderBatch(report);
                case text -> TerminalRenderer.renderBatch(report);
            };
        } catch (IOException e) {
            err.println("ERROR [SERIALIZATION]: Failed to serialize BatchReport: " + e.getMessage());
            return EXIT_ERROR;
        }

        if (!emitRenderedOutput(rendered, outputPath, out, err)) {
            return EXIT_ERROR;
        }
        return mapBatchExitCode(report, strict, allowErrors);
    }

    /** Writes rendered report text either to {@code outputPath} (creating parent dirs) or to stdout. */
    private static boolean emitRenderedOutput(String rendered, Path outputPath, PrintWriter out, PrintWriter err) {
        if (outputPath != null) {
            try {
                Path parent = outputPath.toAbsolutePath().getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
                Files.writeString(outputPath, rendered);
                return true;
            } catch (IOException e) {
                err.println("ERROR [IO]: Failed to write report to " + outputPath + ": " + e.getMessage());
                return false;
            }
        }
        out.print(rendered);
        out.flush();
        return true;
    }

    /** Loads a YAML policy from disk, or returns {@link PolicyConfig#defaults()} when no path is given. */
    private static PolicyConfig loadPolicy(Path policyPath) throws IOException {
        if (policyPath == null) {
            return PolicyConfig.defaults();
        }
        return PolicyConfig.fromYaml(policyPath);
    }

    /** Writes any model object as pretty-printed UTF-8 JSON, creating parent directories if needed. */
    private static void writeJsonFile(Path targetFile, Object payload) throws IOException {
        Path parent = targetFile.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        JsonSupport.prettyMapper().writeValue(targetFile.toFile(), payload);
    }

    /** Maps a single {@link Verdict} + {@code --strict} flag to the locked CLI exit codes. */
    static int mapVerdictToExitCode(Verdict verdict, boolean strict) {
        if (verdict == Verdict.FAIL) {
            return EXIT_POLICY_FAIL;
        }
        if (verdict == Verdict.WARN && strict) {
            return EXIT_POLICY_FAIL;
        }
        return EXIT_PASS;
    }

    /** Maps a {@link BatchReport} to the locked exit codes ({@code 2} on errors, {@code 1} on fail/strict-warn). */
    static int mapBatchExitCode(BatchReport report, boolean strict, boolean allowErrors) {
        if (report.summary().errored() > 0 && !allowErrors) {
            return EXIT_ERROR;
        }
        if (report.summary().failed() > 0) {
            return EXIT_POLICY_FAIL;
        }
        if (strict && (report.summary().warned() > 0 || report.summary().skipped() > 0)) {
            return EXIT_POLICY_FAIL;
        }
        return EXIT_PASS;
    }
}
