package dev.llmfirewall.collector.mask;

import dev.llmfirewall.collector.detect.Detection;
import dev.llmfirewall.collector.detect.pii.RegexPiiDetector;
import dev.llmfirewall.collector.label.Segment;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Builds the persisted excerpt for an INJECTION detection:
 * <ol>
 *   <li>Take the detection with maxChars plus {@link #PII_MARGIN} of the segment's text
 *       on each side.</li>
 *   <li>PII-mask the window: run the regex PII detector on it and apply
 *       {@link PiiMasker#maskSpans}. The NER model is not run here, for cost.</li>
 *   <li>Render format and control characters (tag characters, zero-width, bidi
 *       controls, C0/C1 controls) and lone surrogates as {@code <U+E0041>}, so the
 *       excerpt is readable and does not itself carry a hidden payload. Tab, line feed
 *       and carriage return become a space.</li>
 *   <li>Truncate to at most maxChars code points, keeping the detection's center as
 *       centered as possible, with {@code …} at each cut edge.</li>
 * </ol>
 * Masking happens before truncation, so a secret cut in half at the edge cannot escape
 * masking. Thread-safe.
 */
public final class ExcerptBuilder {

    /**
     * Longer than any value the PII patterns match, a 4096-bit RSA private key block
     * included. A value cut by the window's edge then cannot reach the part that is kept.
     */
    static final int PII_MARGIN = 4096;

    private final RegexPiiDetector pii;
    private final PiiMasker masker;
    private final int maxChars;

    /** @throws IllegalArgumentException if {@code maxChars} is less than 3 */
    public ExcerptBuilder(RegexPiiDetector piiForMasking, PiiMasker masker, int maxChars) {
        if (maxChars < 3) {
            throw new IllegalArgumentException("maxChars must be at least 3: " + maxChars);
        }
        this.pii = piiForMasking;
        this.masker = masker;
        this.maxChars = maxChars;
    }

    public String excerpt(Detection injection) {
        final Segment segment = injection.segment();
        final String text = segment.text();
        final int pad = maxChars + PII_MARGIN;
        int from = Math.max(0, injection.start() - pad);
        int to = Math.min(text.length(), injection.end() + pad);
        if (from > 0 && Character.isLowSurrogate(text.charAt(from))) {
            from--;
        }
        if (to < text.length() && Character.isLowSurrogate(text.charAt(to))) {
            to++;
        }
        final String window = text.substring(from, to);
        final List<Detection> found = pii.detect(new Segment(segment.source(), segment.direction(), window, segment.location()));
        // Split the window where no PII span crosses, so the center's position survives masking.
        int center = (injection.start() + injection.end()) / 2 - from;
        for (boolean moved = true; moved; ) {
            moved = false;
            for (Detection d : found) {
                if (d.start() < center && center < d.end()) {
                    center = d.end();
                    moved = true;
                }
            }
        }
        final List<Detection> left = new ArrayList<>();
        final List<Detection> right = new ArrayList<>();
        for (Detection d : found) {
            if (d.end() <= center) {
                left.add(d);
            } else {
                right.add(new Detection(d.detector(), d.detectorVersion(), d.category(), d.subtype(), d.segment(),
                                        d.start() - center, d.end() - center, d.score()));
            }
        }
        final String head = visible(masker.maskSpans(window.substring(0, center), left));
        final String tail = visible(masker.maskSpans(window.substring(center), right));
        return truncate((head + tail).codePoints().toArray(), head.codePointCount(0, head.length()));
    }

    private String truncate(int[] codePoints, int center) {
        final int n = codePoints.length;
        if (n <= maxChars) {
            return new String(codePoints, 0, n);
        }
        final int inner = maxChars - 2;
        int from = Math.max(0, Math.min(center - inner / 2, n - inner));
        int to = from + inner;
        if (from == 0) {
            to++;
        } else if (to == n) {
            from--;
        }
        return (from > 0 ? "\u2026" : "") + new String(codePoints, from, to - from) + (to < n ? "\u2026" : "");
    }

    private static String visible(String text) {
        final StringBuilder out = new StringBuilder(text.length());
        text.codePoints().forEach(cp -> {
            if (cp == '\t' || cp == '\n' || cp == '\r') {
                out.append(' ');
            } else {
                final int type = Character.getType(cp);
                if (type == Character.FORMAT || type == Character.CONTROL || type == Character.SURROGATE) {
                    out.append("<U+").append(Integer.toHexString(cp).toUpperCase(Locale.ROOT)).append('>');
                } else {
                    out.appendCodePoint(cp);
                }
            }
        });
        return out.toString();
    }
}
