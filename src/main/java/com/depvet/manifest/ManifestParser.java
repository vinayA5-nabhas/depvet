package com.depvet.manifest;

import com.depvet.model.BatchReport.SkippedEntry;
import com.depvet.model.PackageRef;
import com.depvet.output.JsonSupport;
import com.fasterxml.jackson.databind.JsonNode;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Strictly read-only manifest parser supporting five ecosystems using explicit filename matching:
 * <ul>
 *   <li>Maven: exact {@code pom.xml} (XXE-hardened DOM + {@code <properties>} substitution)</li>
 *   <li>npm: exact {@code package.json}, {@code package-lock.json}, or {@code npm-shrinkwrap.json}</li>
 *   <li>Python: {@code requirements.txt}, {@code requirements-*.txt}, or {@code *-requirements.txt}</li>
 *   <li>Go: exact {@code go.mod} (single-line and block {@code require} directives)</li>
 * </ul>
 *
 * <p><strong>Filename &amp; lockfile behavior:</strong>
 * <ul>
 *   <li><strong>No loose extension matching:</strong> arbitrary files such as {@code notes.txt},
 *       {@code config.json}, or {@code settings.xml} are rejected with {@link IllegalArgumentException}.</li>
 *   <li><strong>Unsupported lockfiles reported as {@code SKIPPED}:</strong> known lockfiles not yet
 *       parsed in v1 (such as {@code yarn.lock}, {@code pnpm-lock.yaml}, {@code poetry.lock},
 *       {@code Pipfile.lock}, {@code Cargo.lock}, {@code Gemfile.lock}, {@code go.sum},
 *       {@code uv.lock}, {@code composer.lock}, or {@code packages.lock.json}) return zero packages
 *       and an explicit {@link SkippedEntry} instead of failing abruptly.</li>
 *   <li><strong>Security guarantee:</strong> never invokes {@code mvn}, {@code npm}, {@code pip}, or {@code go}.</li>
 * </ul>
 */
public class ManifestParser {

    /**
     * Known dependency lockfiles not parsed in v1; reported transparently as {@code SKIPPED}
     * rather than failing with an invalid-manifest error or mis-parsing them.
     */
    public static final Set<String> UNSUPPORTED_LOCKFILES = Set.of(
            "yarn.lock",
            "pnpm-lock.yaml",
            "poetry.lock",
            "pipfile.lock",
            "cargo.lock",
            "gemfile.lock",
            "go.sum",
            "uv.lock",
            "composer.lock",
            "packages.lock.json"
    );

    /** Matches Maven property placeholders such as {@code ${jackson.version}}. */
    private static final Pattern MAVEN_PROP_PATTERN = Pattern.compile("\\$\\{([^}]+)\\}");

    /** Matches exact npm semver pins while rejecting floating ranges ({@code ^}, {@code ~}, etc.). */
    private static final Pattern EXACT_NPM_VERSION = Pattern.compile(
            "^[0-9]+\\.[0-9]+\\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\\+[0-9A-Za-z.-]+)?$"
    );

    /**
     * Matches exact Python requirement pins such as {@code requests==2.32.3},
     * {@code uvicorn[standard]==0.32.0}, or {@code pkg===1.0.0}.
     */
    private static final Pattern EXACT_PIP_PIN = Pattern.compile(
            "^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\\[[^\\]]+\\])?\\s*===?\\s*([A-Za-z0-9._!+-]+)$"
    );

    /** Matches a Go module path + version pair inside {@code go.mod}, e.g. {@code github.com/gin-gonic/gin v1.10.0}. */
    private static final Pattern GO_REQUIRE_ENTRY = Pattern.compile(
            "^(\\S+)\\s+(v[0-9]+\\.[0-9]+\\.[0-9]+[^\\s]*)$"
    );

    /** Creates a stateless {@link ManifestParser} instance. */
    public ManifestParser() {}

    /**
     * Detects the manifest format strictly by filename and parses pinned dependencies read-only.
     *
     * <p>Known unsupported lockfiles (such as {@code yarn.lock} and {@code pnpm-lock.yaml}) are
     * returned as a {@link ManifestParseResult} with zero packages and one {@code SKIPPED} entry.
     * Arbitrary unrelated filenames (such as {@code notes.txt}) throw {@link IllegalArgumentException}.
     *
     * @param manifestPath path to a supported manifest or known lockfile
     * @param includeDev   if {@code true}, includes Maven {@code test}-scoped, npm {@code devDependencies},
     *                     and Go {@code // indirect} entries
     * @return {@link ManifestParseResult} with exact pinned packages and any skipped entries
     * @throws IOException              if the file cannot be read or is malformed XML/JSON
     * @throws IllegalArgumentException if the filename is neither a supported manifest nor a recognized lockfile
     */
    public ManifestParseResult parse(Path manifestPath, boolean includeDev) throws IOException {
        if (manifestPath == null || !Files.isRegularFile(manifestPath)) {
            throw new IOException("Manifest file does not exist: " + manifestPath);
        }

        String originalName = manifestPath.getFileName().toString();
        String lowerName = originalName.toLowerCase(Locale.ROOT);

        // Step 1: Match exact supported manifest filenames (never bare extensions like *.txt or *.xml).
        if ("pom.xml".equals(lowerName)) {
            return parsePomXml(manifestPath, includeDev);
        }
        if ("package-lock.json".equals(lowerName) || "npm-shrinkwrap.json".equals(lowerName)) {
            return parsePackageLockJson(manifestPath, includeDev);
        }
        if ("package.json".equals(lowerName)) {
            return parsePackageJson(manifestPath, includeDev);
        }
        if (isRequirementsFilename(lowerName)) {
            return parseRequirementsTxt(manifestPath);
        }
        if ("go.mod".equals(lowerName)) {
            return parseGoMod(manifestPath, includeDev);
        }

        // Step 2: Report known unsupported lockfiles transparently as SKIPPED instead of mis-parsing or crashing.
        if (UNSUPPORTED_LOCKFILES.contains(lowerName)) {
            return new ManifestParseResult(
                    originalName,
                    List.of(),
                    List.of(new SkippedEntry(
                            originalName,
                            "Unsupported lockfile format '" + originalName
                                    + "'; read-only scan currently supports pom.xml, package.json, package-lock.json, "
                                    + "npm-shrinkwrap.json, requirements*.txt, and go.mod"
                    ))
            );
        }

        // Step 3: Reject arbitrary unrelated files (e.g., notes.txt, config.json, settings.xml).
        throw new IllegalArgumentException(
                "Unsupported manifest filename '" + originalName
                        + "'. Supported filenames: pom.xml, package.json, package-lock.json, "
                        + "npm-shrinkwrap.json, requirements.txt (or requirements-*.txt / *-requirements.txt), go.mod");
    }

    /**
     * Checks whether a lowercase filename matches standard Python requirements naming conventions:
     * {@code requirements.txt}, {@code requirements-*.txt}, or {@code *-requirements.txt}.
     * Rejects unrelated text files like {@code notes.txt}.
     *
     * @param lowerName lowercase filename without directory path
     * @return {@code true} if the filename is a recognized Python requirements file
     */
    static boolean isRequirementsFilename(String lowerName) {
        if ("requirements.txt".equals(lowerName)) {
            return true;
        }
        if (!lowerName.endsWith(".txt")) {
            return false;
        }
        return lowerName.startsWith("requirements-")
                || lowerName.startsWith("requirements_")
                || lowerName.endsWith("-requirements.txt")
                || lowerName.endsWith("_requirements.txt");
    }

    /** Parses a Maven {@code pom.xml} file read-only with XXE protection and {@code <properties>} substitution. */
    private ManifestParseResult parsePomXml(Path pomPath, boolean includeDev) throws IOException {
        Document doc = parseSecureXml(pomPath);
        Element project = doc.getDocumentElement();
        if (project == null || !"project".equals(project.getLocalName() != null ? project.getLocalName() : project.getTagName())) {
            throw new IOException("Invalid pom.xml: root element must be <project>");
        }

        Map<String, String> properties = new HashMap<>();
        String projectVersion = directChildText(project, "version");
        if (projectVersion != null && !projectVersion.isBlank()) {
            properties.put("project.version", projectVersion.trim());
        }
        Element propsElement = firstDirectChild(project, "properties");
        if (propsElement != null) {
            NodeList propNodes = propsElement.getChildNodes();
            for (int i = 0; i < propNodes.getLength(); i++) {
                Node node = propNodes.item(i);
                if (node instanceof Element propEl) {
                    String val = propEl.getTextContent();
                    if (val != null) {
                        properties.put(propEl.getTagName().trim(), val.trim());
                    }
                }
            }
        }

        Map<String, PackageRef> uniquePackages = new LinkedHashMap<>();
        List<SkippedEntry> skipped = new ArrayList<>();

        Element depsElement = firstDirectChild(project, "dependencies");
        if (depsElement != null) {
            NodeList depNodes = depsElement.getChildNodes();
            for (int i = 0; i < depNodes.getLength(); i++) {
                Node node = depNodes.item(i);
                if (!(node instanceof Element depEl) || !"dependency".equals(depEl.getTagName())) {
                    continue;
                }

                String scope = directChildText(depEl, "scope");
                if (!includeDev && "test".equalsIgnoreCase(scope)) {
                    continue;
                }

                String groupId = resolveMavenProperties(directChildText(depEl, "groupId"), properties);
                String artifactId = resolveMavenProperties(directChildText(depEl, "artifactId"), properties);
                String version = resolveMavenProperties(directChildText(depEl, "version"), properties);
                String coordLabel = "maven:" + safeText(groupId) + ":" + safeText(artifactId);

                if (groupId == null || groupId.isBlank() || artifactId == null || artifactId.isBlank()) {
                    skipped.add(new SkippedEntry(coordLabel, "Missing <groupId> or <artifactId> in pom.xml"));
                    continue;
                }
                if (version == null || version.isBlank()) {
                    skipped.add(new SkippedEntry(coordLabel,
                            "No explicit <version> (likely managed by parent POM or BOM); read-only scan does not run mvn"));
                    continue;
                }
                if (version.contains("${")) {
                    skipped.add(new SkippedEntry(coordLabel + "@" + version,
                            "Unresolved Maven property placeholder; define in <properties> or pass an exact coordinate"));
                    continue;
                }
                if (version.contains(",") || version.startsWith("[") || version.startsWith("(")) {
                    skipped.add(new SkippedEntry(coordLabel + "@" + version,
                            "Maven version range is not an exact pinned version"));
                    continue;
                }

                PackageRef ref = new PackageRef("maven", groupId + ":" + artifactId, version);
                uniquePackages.putIfAbsent(ref.canonicalId(), ref);
            }
        }

        return new ManifestParseResult("pom.xml", new ArrayList<>(uniquePackages.values()), skipped);
    }

    /** Parses an npm {@code package.json} file read-only for exact semver pins. */
    private ManifestParseResult parsePackageJson(Path packageJsonPath, boolean includeDev) throws IOException {
        JsonNode root = JsonSupport.prettyMapper().readTree(packageJsonPath.toFile());
        if (!root.isObject()) {
            throw new IOException("Invalid package.json: root JSON value must be an object");
        }

        Map<String, PackageRef> uniquePackages = new LinkedHashMap<>();
        List<SkippedEntry> skipped = new ArrayList<>();

        collectNpmDepsSection(root.path("dependencies"), uniquePackages, skipped);
        if (includeDev) {
            collectNpmDepsSection(root.path("devDependencies"), uniquePackages, skipped);
        }

        return new ManifestParseResult("package.json", new ArrayList<>(uniquePackages.values()), skipped);
    }

    /** Parses an npm {@code package-lock.json} / {@code npm-shrinkwrap.json} (v2/v3) read-only for exact versions. */
    private ManifestParseResult parsePackageLockJson(Path lockPath, boolean includeDev) throws IOException {
        JsonNode root = JsonSupport.prettyMapper().readTree(lockPath.toFile());
        JsonNode packagesNode = root.path("packages");
        if (!packagesNode.isObject()) {
            throw new IOException("Unsupported lockfile JSON: expected lockfileVersion 2/3 'packages' object");
        }

        Map<String, PackageRef> uniquePackages = new LinkedHashMap<>();
        List<SkippedEntry> skipped = new ArrayList<>();

        Iterator<Map.Entry<String, JsonNode>> fields = packagesNode.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> entry = fields.next();
            String key = entry.getKey();
            JsonNode pkgNode = entry.getValue();

            if (!key.startsWith("node_modules/")) {
                continue;
            }
            String pkgName = key.substring("node_modules/".length());
            if (pkgName.contains("node_modules/")) {
                continue;
            }

            boolean isDev = pkgNode.path("dev").asBoolean(false);
            if (!includeDev && isDev) {
                continue;
            }

            String version = pkgNode.path("version").asText("");
            if (version.isBlank()) {
                skipped.add(new SkippedEntry("npm:" + pkgName, "Missing exact version in lockfile"));
                continue;
            }

            PackageRef ref = new PackageRef("npm", pkgName, version);
            uniquePackages.putIfAbsent(ref.canonicalId(), ref);
        }

        return new ManifestParseResult(lockPath.getFileName().toString(), new ArrayList<>(uniquePackages.values()), skipped);
    }

    /**
     * Parses a Python requirements file read-only.
     * Collects exact {@code ==}/{@code ===} pins (stripping extras and environment markers) and skips
     * floating ranges ({@code >=}, {@code ~=}), option flags ({@code -r}, {@code -e}), and direct URLs.
     */
    private ManifestParseResult parseRequirementsTxt(Path reqPath) throws IOException {
        List<String> lines = Files.readAllLines(reqPath, StandardCharsets.UTF_8);
        Map<String, PackageRef> uniquePackages = new LinkedHashMap<>();
        List<SkippedEntry> skipped = new ArrayList<>();

        for (String rawLine : lines) {
            int hashIdx = rawLine.indexOf('#');
            String line = (hashIdx >= 0 ? rawLine.substring(0, hashIdx) : rawLine).trim();
            if (line.isEmpty()) {
                continue;
            }

            if (line.startsWith("-")) {
                skipped.add(new SkippedEntry("pypi:" + line,
                        "Pip directive/option skipped; read-only scan does not follow -r/-e or run pip"));
                continue;
            }

            int semiIdx = line.indexOf(';');
            String specPart = (semiIdx >= 0 ? line.substring(0, semiIdx) : line).trim();
            if (specPart.endsWith("\\")) {
                specPart = specPart.substring(0, specPart.length() - 1).trim();
            }
            int optIdx = specPart.indexOf(" --");
            if (optIdx > 0) {
                specPart = specPart.substring(0, optIdx).trim();
            }

            Matcher exact = EXACT_PIP_PIN.matcher(specPart);
            if (exact.matches()) {
                String pkgName = exact.group(1);
                String version = exact.group(2);
                PackageRef ref = new PackageRef("pypi", pkgName, version);
                uniquePackages.putIfAbsent(ref.canonicalId(), ref);
            } else {
                skipped.add(new SkippedEntry("pypi:" + specPart,
                        "Unpinned or URL/VCS Python requirement; pin exact version with '==' for deterministic vetting"));
            }
        }

        return new ManifestParseResult(reqPath.getFileName().toString(), new ArrayList<>(uniquePackages.values()), skipped);
    }

    /**
     * Parses a Go {@code go.mod} file read-only for exact module versions inside {@code require} statements.
     * Collects direct requirements by default; pass {@code includeDev = true} to also include {@code // indirect} lines.
     */
    private ManifestParseResult parseGoMod(Path goModPath, boolean includeDev) throws IOException {
        List<String> lines = Files.readAllLines(goModPath, StandardCharsets.UTF_8);
        Map<String, PackageRef> uniquePackages = new LinkedHashMap<>();
        List<SkippedEntry> skipped = new ArrayList<>();

        boolean inRequireBlock = false;
        for (String rawLine : lines) {
            String trimmed = rawLine.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("//")) {
                continue;
            }

            if (trimmed.startsWith("require (") || trimmed.equals("require(")) {
                inRequireBlock = true;
                continue;
            }
            if (inRequireBlock && trimmed.startsWith(")")) {
                inRequireBlock = false;
                continue;
            }

            String entryLine = null;
            if (inRequireBlock) {
                entryLine = trimmed;
            } else if (trimmed.startsWith("require ")) {
                entryLine = trimmed.substring("require ".length()).trim();
            }
            if (entryLine == null) {
                continue;
            }

            boolean isIndirect = entryLine.contains("// indirect");
            int commentIdx = entryLine.indexOf("//");
            String cleanEntry = (commentIdx >= 0 ? entryLine.substring(0, commentIdx) : entryLine).trim();
            if (cleanEntry.isEmpty()) {
                continue;
            }
            if (isIndirect && !includeDev) {
                continue;
            }

            Matcher match = GO_REQUIRE_ENTRY.matcher(cleanEntry);
            if (match.matches()) {
                String modulePath = match.group(1);
                String version = match.group(2);
                PackageRef ref = new PackageRef("go", modulePath, version);
                uniquePackages.putIfAbsent(ref.canonicalId(), ref);
            } else {
                skipped.add(new SkippedEntry("go:" + cleanEntry,
                        "Unrecognized or unpinned go.mod require entry"));
            }
        }

        return new ManifestParseResult("go.mod", new ArrayList<>(uniquePackages.values()), skipped);
    }

    /** Extracts exact npm versions from a {@code dependencies} or {@code devDependencies} JSON object. */
    private void collectNpmDepsSection(
            JsonNode depsObject,
            Map<String, PackageRef> uniquePackages,
            List<SkippedEntry> skipped
    ) {
        if (!depsObject.isObject()) {
            return;
        }
        Iterator<Map.Entry<String, JsonNode>> fields = depsObject.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> entry = fields.next();
            String pkgName = entry.getKey().trim();
            String versionSpec = entry.getValue().asText("").trim();

            if (EXACT_NPM_VERSION.matcher(versionSpec).matches()) {
                PackageRef ref = new PackageRef("npm", pkgName, versionSpec);
                uniquePackages.putIfAbsent(ref.canonicalId(), ref);
            } else {
                skipped.add(new SkippedEntry(
                        "npm:" + pkgName + "@" + versionSpec,
                        "Unpinned version spec '" + versionSpec
                                + "'; read-only scan never runs npm install (pin exact version or scan package-lock.json)"
                ));
            }
        }
    }

    /** Parses XML with strict XXE defenses (disables DOCTYPE and external entities). */
    private Document parseSecureXml(Path xmlPath) throws IOException {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);

            DocumentBuilder builder = factory.newDocumentBuilder();
            try (InputStream in = Files.newInputStream(xmlPath)) {
                return builder.parse(in);
            }
        } catch (ParserConfigurationException | SAXException e) {
            throw new IOException("Failed to parse XML manifest securely: " + e.getMessage(), e);
        }
    }

    /** Substitutes known {@code ${key}} Maven properties in a string (single pass). */
    private static String resolveMavenProperties(String raw, Map<String, String> properties) {
        if (raw == null || !raw.contains("${")) {
            return raw == null ? null : raw.trim();
        }
        Matcher matcher = MAVEN_PROP_PATTERN.matcher(raw.trim());
        StringBuilder sb = new StringBuilder();
        while (matcher.find()) {
            String key = matcher.group(1).trim();
            String replacement = properties.getOrDefault(key, matcher.group(0));
            matcher.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        matcher.appendTail(sb);
        return sb.toString().trim();
    }

    /** Returns the first direct child element matching {@code tagName}, or {@code null} if absent. */
    private static Element firstDirectChild(Element parent, String tagName) {
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node n = children.item(i);
            if (n instanceof Element el && tagName.equals(el.getTagName())) {
                return el;
            }
        }
        return null;
    }

    /** Returns trimmed text of the first direct child element matching {@code tagName}, or {@code null}. */
    private static String directChildText(Element parent, String tagName) {
        Element el = firstDirectChild(parent, tagName);
        return el == null ? null : el.getTextContent().trim();
    }

    /** Formats missing XML coordinate parts cleanly for skipped messages. */
    private static String safeText(String val) {
        return (val == null || val.isBlank()) ? "<missing>" : val;
    }
}
