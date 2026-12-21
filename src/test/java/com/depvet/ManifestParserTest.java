package com.depvet;

import com.depvet.manifest.ManifestParseResult;
import com.depvet.manifest.ManifestParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for read-only {@link ManifestParser} covering strict filename matching,
 * unsupported lockfiles reported as {@code SKIPPED}, XXE rejection, and all 5 supported manifest types.
 */
class ManifestParserTest {

    private final ManifestParser parser = new ManifestParser();

    @Test
    void parsesPomXmlPropertiesSkipsBomManagedAndRespectsTestScope(@TempDir Path tempDir) throws Exception {
        Path pom = tempDir.resolve("pom.xml");
        Files.writeString(pom, """
                <project xmlns="http://maven.apache.org/POM/4.0.0">
                    <modelVersion>4.0.0</modelVersion>
                    <groupId>com.example</groupId>
                    <artifactId>demo</artifactId>
                    <version>1.0.0</version>
                    <properties>
                        <picocli.version>4.7.7</picocli.version>
                    </properties>
                    <dependencies>
                        <dependency>
                            <groupId>info.picocli</groupId>
                            <artifactId>picocli</artifactId>
                            <version>${picocli.version}</version>
                        </dependency>
                        <dependency>
                            <groupId>com.fasterxml.jackson.core</groupId>
                            <artifactId>jackson-databind</artifactId>
                        </dependency>
                        <dependency>
                            <groupId>org.junit.jupiter</groupId>
                            <artifactId>junit-jupiter</artifactId>
                            <version>5.14.5</version>
                            <scope>test</scope>
                        </dependency>
                    </dependencies>
                </project>
                """);

        ManifestParseResult prodOnly = parser.parse(pom, false);
        assertEquals(1, prodOnly.packages().size());
        assertEquals("maven:info.picocli:picocli@4.7.7", prodOnly.packages().get(0).canonicalId());
        assertEquals(1, prodOnly.skipped().size());

        ManifestParseResult withDev = parser.parse(pom, true);
        assertEquals(2, withDev.packages().size());
    }

    @Test
    void rejectsXxeDoctypeAttackInPomXml(@TempDir Path tempDir) throws Exception {
        Path evilPom = tempDir.resolve("pom.xml");
        Files.writeString(evilPom, """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
                <project><dependencies/></project>
                """);

        assertThrows(IOException.class, () -> parser.parse(evilPom, false));
    }

    @Test
    void rejectsArbitraryExtensionMatchedFilesLikeNotesTxtAndConfigJson(@TempDir Path tempDir) throws Exception {
        Path notes = tempDir.resolve("notes.txt");
        Files.writeString(notes, "requests==2.32.3\n");
        assertThrows(IllegalArgumentException.class, () -> parser.parse(notes, false));

        Path configJson = tempDir.resolve("config.json");
        Files.writeString(configJson, "{\"dependencies\":{\"lodash\":\"4.17.21\"}}");
        assertThrows(IllegalArgumentException.class, () -> parser.parse(configJson, false));

        Path settingsXml = tempDir.resolve("settings.xml");
        Files.writeString(settingsXml, "<settings/>");
        assertThrows(IllegalArgumentException.class, () -> parser.parse(settingsXml, false));

        Path randomMod = tempDir.resolve("custom.mod");
        Files.writeString(randomMod, "require github.com/google/uuid v1.6.0\n");
        assertThrows(IllegalArgumentException.class, () -> parser.parse(randomMod, false));
    }

    @Test
    void reportsUnsupportedLockfilesAsSkipped(@TempDir Path tempDir) throws Exception {
        Path yarnLock = tempDir.resolve("yarn.lock");
        Files.writeString(yarnLock, "# yarn lockfile v1\n");

        ManifestParseResult yarnRes = parser.parse(yarnLock, false);
        assertTrue(yarnRes.packages().isEmpty());
        assertEquals(1, yarnRes.skipped().size());
        assertEquals("yarn.lock", yarnRes.skipped().get(0).coordinate());
        assertTrue(yarnRes.skipped().get(0).reason().contains("Unsupported lockfile format"));

        Path pnpmLock = tempDir.resolve("pnpm-lock.yaml");
        Files.writeString(pnpmLock, "lockfileVersion: '9.0'\n");

        ManifestParseResult pnpmRes = parser.parse(pnpmLock, false);
        assertTrue(pnpmRes.packages().isEmpty());
        assertEquals(1, pnpmRes.skipped().size());
        assertEquals("pnpm-lock.yaml", pnpmRes.skipped().get(0).coordinate());
    }

    @Test
    void parsesPackageJsonAndPackageLockJson(@TempDir Path tempDir) throws Exception {
        Path pkgJson = tempDir.resolve("package.json");
        Files.writeString(pkgJson, """
                {
                  "name": "demo",
                  "dependencies": { "lodash": "4.17.21", "axios": "^1.7.0" },
                  "devDependencies": { "typescript": "5.7.2" }
                }
                """);

        ManifestParseResult pkgRes = parser.parse(pkgJson, false);
        assertEquals(1, pkgRes.packages().size());
        assertEquals("npm:lodash@4.17.21", pkgRes.packages().get(0).canonicalId());
        assertEquals(1, pkgRes.skipped().size());

        Path lockFile = tempDir.resolve("package-lock.json");
        Files.writeString(lockFile, """
                {
                  "name": "demo",
                  "lockfileVersion": 3,
                  "packages": {
                    "": { "name": "demo", "version": "1.0.0" },
                    "node_modules/lodash": { "version": "4.17.21" },
                    "node_modules/@types/node": { "version": "22.10.0", "dev": true }
                  }
                }
                """);

        assertEquals(1, parser.parse(lockFile, false).packages().size());
        assertEquals(2, parser.parse(lockFile, true).packages().size());
    }

    @Test
    void parsesRequirementsTxtVariantsExactPinsAndSkipsRangesAndDirectives(@TempDir Path tempDir) throws Exception {
        Path reqs = tempDir.resolve("requirements-prod.txt");
        Files.writeString(reqs, """
                # Core pinned packages
                requests==2.32.3
                uvicorn[standard]==0.32.0 ; python_version >= "3.10" # inline comment
                flask>=3.0.0
                -r dev-requirements.txt
                """);

        ManifestParseResult res = parser.parse(reqs, false);
        assertEquals(2, res.packages().size());
        assertEquals("pypi:requests@2.32.3", res.packages().get(0).canonicalId());
        assertEquals("pypi:uvicorn@0.32.0", res.packages().get(1).canonicalId());
        assertEquals(2, res.skipped().size());
    }

    @Test
    void parsesGoModDirectAndOptionalIndirectRequirements(@TempDir Path tempDir) throws Exception {
        Path goMod = tempDir.resolve("go.mod");
        Files.writeString(goMod, """
                module example.com/demo

                go 1.23

                require (
                    github.com/gin-gonic/gin v1.10.0
                    golang.org/x/sys v0.27.0 // indirect
                )

                require github.com/google/uuid v1.6.0
                """);

        ManifestParseResult directOnly = parser.parse(goMod, false);
        assertEquals(2, directOnly.packages().size());
        assertEquals("go:github.com/gin-gonic/gin@v1.10.0", directOnly.packages().get(0).canonicalId());
        assertEquals("go:github.com/google/uuid@v1.6.0", directOnly.packages().get(1).canonicalId());

        ManifestParseResult withIndirect = parser.parse(goMod, true);
        assertEquals(3, withIndirect.packages().size());
    }
}
