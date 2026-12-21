package com.depvet;

import com.depvet.output.TerminalSanitizer;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Dedicated security-control unit tests for {@link TerminalSanitizer}.
 * Verifies ANSI CSI/OSC stripping, control-character removal, Markdown table/link escaping,
 * and OWASP HTML XSS escaping against hostile third-party strings.
 */
class TerminalSanitizerTest {

    @Test
    void sanitizeHandlesNullAndStripsCsiOscAndControlCharacters() {
        assertEquals("", TerminalSanitizer.sanitize(null));
        assertEquals("", TerminalSanitizer.sanitize(""));

        // CSI color + cursor-up spoof, BEL-terminated OSC title spoof, ST-terminated OSC, and CR/LF/TAB/NUL
        String hostile = "\u001B[31mFAKE PASS\u001B[0m"
                + "\u001B[2A"
                + "\u001B]0;pwned-title\u0007"
                + "\u001B]52;c;ZGF0YQ==\u001B\\"
                + "\r\n\t\0Clean Text";

        assertEquals("FAKE PASSClean Text", TerminalSanitizer.sanitize(hostile));
    }

    @Test
    void sanitizeForMarkdownStripsAnsiAndEscapesTableLinkAndHtmlCharacters() {
        String hostile = "\u001B[32mcol1\u001B[0m | `code` [click](https://evil.test) <img src=x> \\slash";
        String safe = TerminalSanitizer.sanitizeForMarkdown(hostile);

        // ANSI removed, pipes/backticks/brackets/backslashes/angle brackets neutralized
        assertFalse(safe.contains("\u001B"));
        assertTrue(safe.contains("\\|"));
        assertTrue(safe.contains("\\`code\\`"));
        assertTrue(safe.contains("\\[click\\]"));
        assertTrue(safe.contains("&lt;img src=x&gt;"));
        assertTrue(safe.contains("\\\\slash"));
    }

    @Test
    void sanitizeForHtmlStripsAnsiAndEscapesAllFiveOwaspHtmlCharacters() {
        String hostile = "\u001B[31m& <script>alert(\"x\" & 'y')</script>\u001B[0m";
        String safe = TerminalSanitizer.sanitizeForHtml(hostile);

        assertEquals("&amp; &lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;", safe);
        assertFalse(safe.contains("<script>"));
        assertFalse(safe.contains("\u001B"));
    }
}
