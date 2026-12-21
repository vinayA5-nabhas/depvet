package com.depvet.client;

/**
 * Checked exception representing a runtime or upstream API failure (mapped to CLI exit code {@code 2}).
 *
 * <p>Covers HTTP {@code 429} rate limits, HTTP {@code 5xx} outages, network timeouts, DNS failures,
 * and invalid JSON. Expected HTTP {@code 404} misses map to {@code Coverage = false} ({@code UNKNOWN}).
 */
public class UpstreamApiException extends Exception {

    /** HTTP status code returned by the upstream API, or {@code -1} for network/timeout errors. */
    private final int statusCode;

    /**
     * Constructs an exception for an HTTP error response.
     *
     * @param message    human-readable failure summary
     * @param statusCode HTTP status code returned by the server
     */
    public UpstreamApiException(String message, int statusCode) {
        super(message);
        this.statusCode = statusCode;
    }

    /**
     * Constructs an exception for a network, timeout, or JSON parsing failure.
     *
     * @param message human-readable failure summary
     * @param cause   underlying exception
     */
    public UpstreamApiException(String message, Throwable cause) {
        super(message, cause);
        this.statusCode = -1;
    }

    /**
     * Returns the upstream HTTP status code, or {@code -1} if no HTTP response was received.
     *
     * @return HTTP status code or {@code -1}
     */
    public int getStatusCode() {
        return statusCode;
    }
}
