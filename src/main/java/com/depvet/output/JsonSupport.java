package com.depvet.output;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

/**
 * Central factory for configured Jackson {@link ObjectMapper} instances.
 *
 * <p>Guarantees consistent ISO-8601 date formatting (e.g., {@code 2026-12-21T05:20:38Z})
 * and pretty-printed output across snapshots, decision records, and batch reports.
 */
public final class JsonSupport {

    /** Shared thread-safe mapper for standard reading and pretty-printed writing. */
    private static final ObjectMapper PRETTY_MAPPER = JsonMapper.builder()
            .addModule(new JavaTimeModule())
            .configure(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS, false)
            .configure(SerializationFeature.INDENT_OUTPUT, true)
            .build();

    /** Utility class; prevent instantiation. */
    private JsonSupport() {}

    /**
     * Returns a shared, thread-safe {@link ObjectMapper} configured for ISO-8601 dates and pretty JSON.
     *
     * @return configured {@link ObjectMapper}
     */
    public static ObjectMapper prettyMapper() {
        return PRETTY_MAPPER;
    }
}
