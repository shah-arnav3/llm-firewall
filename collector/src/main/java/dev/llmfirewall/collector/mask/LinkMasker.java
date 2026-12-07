package dev.llmfirewall.collector.mask;

import dev.llmfirewall.collector.detect.exfil.LinkTarget;
import java.util.Locale;
import java.util.StringJoiner;
import java.util.regex.Pattern;

/**
 * Produces the persisted preview of a link an EXFIL finding reports:
 * {@code scheme://host/…?key=<preview>&…}.
 * <ul>
 *   <li>The scheme ({@code https://}, {@code http://} or {@code //}) and host are kept in
 *       clear, as {@link LinkTarget} finds the host: they say where the data would go.
 *       User info, port and fragment are dropped.</li>
 *   <li>A non-empty path becomes {@code /…}, since a path segment can carry the data.</li>
 *   <li>Each query value becomes its {@link PiiMasker#preview}. A key is kept if it is a
 *       plain name ({@link #PLAIN_KEY}); otherwise it could be the data, and is
 *       previewed too. A parameter without {@code =} is previewed whole.</li>
 * </ul>
 * Text that is not an http(s) or {@code //} URL is previewed whole. Thread-safe.
 */
public final class LinkMasker {

    /**
     * Lower-case letters, {@code _}, {@code .} and {@code -}, at most 24, as in
     * {@code utm_source}. Encoded data mixes case or has digits, so it is never kept.
     */
    private static final Pattern PLAIN_KEY = Pattern.compile("[a-z_.-]{1,24}");
    private static final String SUBTYPE = "url";

    private final PiiMasker masker;

    public LinkMasker(PiiMasker masker) {
        this.masker = masker;
    }

    public String preview(String url) {
        final LinkTarget target = LinkTarget.parse(url).orElse(null);
        if (target == null) {
            return masker.preview(url, SUBTYPE);
        }
        final String lower = url.toLowerCase(Locale.ROOT);
        final String scheme = lower.startsWith("https://") ? "https://" : lower.startsWith("http://") ? "http://" : "//";
        final StringBuilder out = new StringBuilder(scheme).append(target.host());
        if (!target.pathSegments().isEmpty()) {
            out.append("/\u2026");
        }
        if (!target.query().isEmpty()) {
            final StringJoiner query = new StringJoiner("&", "?", "");
            for (String parameter : target.query().split("&", -1)) {
                final int eq = parameter.indexOf('=');
                if (eq < 0) {
                    query.add(masker.preview(parameter, SUBTYPE));
                } else {
                    final String key = parameter.substring(0, eq);
                    query.add((PLAIN_KEY.matcher(key).matches() ? key : masker.preview(key, SUBTYPE))
                              + "=" + masker.preview(parameter.substring(eq + 1), SUBTYPE));
                }
            }
            out.append(query);
        }
        return out.toString();
    }
}
