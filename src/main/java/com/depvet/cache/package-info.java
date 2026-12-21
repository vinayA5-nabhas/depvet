/**
 * Local disk TTL cache for {@link com.depvet.model.EvidenceSnapshot} artifacts.
 * Avoids redundant {@code deps.dev} API calls during repeated checks while honoring explicit TTL
 * expiration and {@code --no-cache} bypass flags.
 */
package com.depvet.cache;
