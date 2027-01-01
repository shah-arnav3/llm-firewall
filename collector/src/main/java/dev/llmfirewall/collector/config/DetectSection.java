package dev.llmfirewall.collector.config;

import com.google.re2j.Pattern;
import com.google.re2j.PatternSyntaxException;
import dev.llmfirewall.collector.config.ConfigLoader.ConfigException;
import dev.llmfirewall.collector.detect.pii.BuiltinPiiPatterns;
import dev.llmfirewall.collector.detect.pii.PiiPattern;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Reads the config's optional {@code detect} section. Keys left out take
 * {@link CollectorConfig.Detect#defaults()}. It checks:
 * <ul>
 *   <li>{@code pii.builtin} is a list of built-in pattern names; an empty list turns the
 *       built-ins off;</li>
 *   <li>each {@code pii.custom_patterns} entry has a {@code name} of 1 to 64 letters,
 *       digits, {@code _} or {@code -}, unique among all patterns, since it is stored as
 *       the finding's subtype, and a {@code regex} that RE2/J compiles;</li>
 *   <li>{@code injection.heuristics.enabled} and {@code injection.hidden_content.enabled}
 *       are booleans;</li>
 *   <li>{@code injection.hidden_content.min_encoded_blob_chars},
 *       {@code injection.excerpt_max_chars} (at most 200) and {@code exfil.min_query_chars}
 *       are positive integers;</li>
 *   <li>{@code exfil.allowlisted_link_domains} is a list of non-empty strings.</li>
 * </ul>
 * The {@code pii.ner} and {@code injection.classifier} keys belong to stages not built yet
 * and are ignored.
 */
final class DetectSection {

    /** The schema's limit on a stored excerpt. */
    static final int MAX_EXCERPT_CHARS = 200;

    private static final java.util.regex.Pattern NAME = java.util.regex.Pattern.compile("[A-Za-z0-9_-]{1,64}");

    private DetectSection() {}

    static CollectorConfig.Detect parse(Map<?, ?> detect) {
        final CollectorConfig.Detect d = CollectorConfig.Detect.defaults();
        final Map<?, ?> pii = ConfigLoader.optionalSection(detect, "pii", "detect.pii");
        final Map<?, ?> injection = ConfigLoader.optionalSection(detect, "injection", "detect.injection");
        final Map<?, ?> heuristics = ConfigLoader.optionalSection(injection, "heuristics", "detect.injection.heuristics");
        final Map<?, ?> hidden = ConfigLoader.optionalSection(injection, "hidden_content", "detect.injection.hidden_content");
        final Map<?, ?> exfil = ConfigLoader.optionalSection(detect, "exfil", "detect.exfil");
        final int excerpt = ConfigLoader.positiveInt(injection, "detect.injection.excerpt_max_chars", d.excerptMaxChars());
        if (excerpt > MAX_EXCERPT_CHARS) {
            throw new ConfigException("detect.injection.excerpt_max_chars: must be at most " + MAX_EXCERPT_CHARS);
        }
        return new CollectorConfig.Detect(
            piiPatterns(pii),
            bool(heuristics, "detect.injection.heuristics.enabled", d.injectionHeuristics()),
            bool(hidden, "detect.injection.hidden_content.enabled", d.hiddenContent()),
            ConfigLoader.positiveInt(hidden, "detect.injection.hidden_content.min_encoded_blob_chars",
                                     d.minEncodedBlobChars()),
            excerpt,
            new LinkedHashSet<>(strings(exfil, "detect.exfil.allowlisted_link_domains", List.copyOf(d.exfilAllowlist()))),
            ConfigLoader.positiveInt(exfil, "detect.exfil.min_query_chars", d.exfilMinQueryChars()));
    }

    private static List<PiiPattern> piiPatterns(Map<?, ?> pii) {
        final List<PiiPattern> out;
        try {
            out = new ArrayList<>(BuiltinPiiPatterns.select(strings(pii, "detect.pii.builtin", BuiltinPiiPatterns.allNames())));
        } catch (IllegalArgumentException e) {
            throw new ConfigException("detect.pii.builtin: " + e.getMessage());
        }
        final Set<String> names = new HashSet<>();
        out.forEach(p -> names.add(p.name()));
        if (!(ConfigLoader.valueOr(pii, "custom_patterns", List.of()) instanceof List<?> custom)) {
            throw new ConfigException("detect.pii.custom_patterns: must be a list");
        }
        for (int i = 0; i < custom.size(); i++) {
            final String key = "detect.pii.custom_patterns[" + i + "]";
            if (!(custom.get(i) instanceof Map<?, ?> entry)) {
                throw new ConfigException(key + ": must be a mapping with name and regex");
            }
            if (!(entry.get("name") instanceof String name) || !NAME.matcher(name).matches()) {
                throw new ConfigException(key + ".name: must be 1 to 64 letters, digits, _ or -");
            }
            if (!names.add(name)) {
                throw new ConfigException(key + ".name: " + name + " is already a pattern name");
            }
            if (!(entry.get("regex") instanceof String regex) || regex.isEmpty()) {
                throw new ConfigException(key + ".regex: must be a non-empty string");
            }
            try {
                out.add(new PiiPattern(name, Pattern.compile(regex), Optional.empty(), 0));
            } catch (PatternSyntaxException e) {
                // The description only: the message would quote the pattern, which may itself be sensitive.
                throw new ConfigException(key + ".regex: not a valid RE2 pattern: " + e.getDescription());
            }
        }
        return out;
    }

    private static boolean bool(Map<?, ?> map, String key, boolean fallback) {
        if (!(ConfigLoader.valueOr(map, lastPart(key), fallback) instanceof Boolean value)) {
            throw new ConfigException(key + ": must be true or false");
        }
        return value;
    }

    private static List<String> strings(Map<?, ?> map, String key, List<String> fallback) {
        if (!(ConfigLoader.valueOr(map, lastPart(key), fallback) instanceof List<?> list)) {
            throw new ConfigException(key + ": must be a list of strings");
        }
        final List<String> out = new ArrayList<>();
        for (Object item : list) {
            if (!(item instanceof String s) || s.isEmpty()) {
                throw new ConfigException(key + ": must be a list of strings");
            }
            out.add(s);
        }
        return out;
    }

    private static String lastPart(String key) {
        return key.substring(key.lastIndexOf('.') + 1);
    }
}
