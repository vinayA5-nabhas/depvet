package com.depvet.output;

import java.util.regex.Pattern;

/**
 * Sanitizes untrusted third-party strings before printing to terminals, Markdown, or HTML reports.
 *
 * <p><strong>Security rationale:</strong> Package names, repository IDs, and advisory summaries come
 * from external third parties. Stripping ANSI escape sequences prevents terminal spoofing, escaping
 * Markdown characters prevents broken tables or link injection in PR comments, and escaping HTML
 * characters prevents cross-site scripting (XSS) in standalone HTML reports.
 */
public final class TerminalSanitizer {

    /** Matches ANSI CSI ({@code ESC[...}) and OSC ({@code ESC]...BEL/ST}) terminal escape sequences. */
    private static final Pattern ANSI_PATTERN = Pattern.compile(
            "\u001B\\[[0-?]*[ -/]*[@-~]|\u001B\\][^\u0007\u001B]*(?:\u0007|\u001B\\\\)"
    );

    /** Matches remaining ISO control characters (CR, LF, TAB, NUL, BEL, stray ESC). */
    private static final Pattern CONTROL_CHARS = Pattern.compile("[\\p{Cntrl}]");

    /** Utility class; prevent instantiation. */
    private TerminalSanitizer() {}

    /**
     * Removes ANSI escape sequences and control characters from an untrusted string.
     *
     * @param untrusted raw text from an upstream API or external file (may be null)
     * @return safe single-line string suitable for terminal display
     */
    public static String sanitize(String untrusted) {
        if (untrusted == null) {
            return "";
        }
        String noAnsi = ANSI_PATTERN.matcher(untrusted).replaceAll("");
        return CONTROL_CHARS.matcher(noAnsi).replaceAll("");
    }

    /**
     * Sanitizes an untrusted string for safe embedding inside a Markdown table cell.
     *
     * @param untrusted raw text from an upstream API or manifest (may be null)
     * @return safe Markdown table cell text
     */
    public static String sanitizeForMarkdown(String untrusted) {
        String clean = sanitize(untrusted);
        return clean
                .replace("\\", "\\\\")
                .replace("|", "\\|")
                .replace("`", "\\`")
                .replace("[", "\\[")
                .replace("]", "\\]")
                .replace("<", "&lt;")
                .replace(">", "&gt;");
    }

    /**
     * Sanitizes an untrusted string for safe embedding inside HTML text nodes and attributes.
     * Escapes all five OWASP HTML-sensitive characters ({@code &}, {@code <}, {@code >}, {@code "}, {@code '}).
     *
     * @param untrusted raw text from an upstream API or manifest (may be null)
     * @return XSS-safe HTML string
     */
    public static String sanitizeForHtml(String untrusted) {
        String clean = sanitize(untrusted);
        return clean
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }
}
