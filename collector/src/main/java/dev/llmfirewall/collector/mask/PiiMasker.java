package dev.llmfirewall.collector.mask;

import dev.llmfirewall.collector.detect.Detection;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Produces the only representations of PII that may be persisted.
 *
 * <p>Preview format: {@code <prefix>…(<N> chars)}, where N is the value's length in
 * code points and prefix is its first {@code min(4, floor(N/4))} code points. So a
 * 40-char token gives {@code abcd…(40 chars)}, an 11-char SSN gives {@code 12…(11 chars)},
 * and a value under 4 chars gives {@code …(3 chars)}. For private_key_block and jwt the
 * prefix is always empty: a key block's header says nothing useful, and a JWT's header
 * can identify the issuer. Stateless and thread-safe.
 */
public final class PiiMasker {

    private static final Set<String> NO_PREFIX = Set.of("private_key_block", "jwt");
    private static final int MAX_PREFIX = 4;

    public String preview(CharSequence value, String subtype) {
        final String text = value.toString();
        final int length = text.codePointCount(0, text.length());
        final int prefix = NO_PREFIX.contains(subtype) ? 0 : Math.min(MAX_PREFIX, length / 4);
        return text.substring(0, text.offsetByCodePoints(0, prefix)) + "\u2026(" + length + " chars)";
    }

    /**
     * Returns {@code text} with every span replaced by {@code [<SUBTYPE>]} (e.g. {@code [EMAIL]}).
     * Overlapping spans are merged and take the subtype of the one that starts first.
     * Masking a whole window before truncating it keeps a value cut at the edge masked.
     *
     * @param piiDetections detections whose offsets index into {@code text}
     * @throws IllegalArgumentException if a span lies outside {@code text}
     */
    public String maskSpans(String text, List<Detection> piiDetections) {
        final List<Detection> sorted = new ArrayList<>(piiDetections);
        sorted.sort(Comparator.comparingInt(Detection::start).thenComparingInt(d -> -d.end()));
        final StringBuilder out = new StringBuilder(text.length());
        int copied = 0;
        for (Detection d : sorted) {
            if (d.start() < 0 || d.end() > text.length() || d.start() > d.end()) {
                throw new IllegalArgumentException("span " + d.start() + "-" + d.end() + " outside text of length " + text.length());
            }
            if (d.end() <= copied) {
                continue;
            }
            if (d.start() >= copied) {
                out.append(text, copied, d.start()).append('[').append(d.subtype().toUpperCase(Locale.ROOT)).append(']');
            }
            copied = d.end();
        }
        return out.append(text, copied, text.length()).toString();
    }
}
