package dev.llmfirewall.collector.mask;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import dev.llmfirewall.collector.detect.Detection;
import dev.llmfirewall.collector.detect.FindingCategory;
import dev.llmfirewall.collector.label.Direction;
import dev.llmfirewall.collector.label.Segment;
import dev.llmfirewall.collector.label.Source;
import java.util.List;
import org.junit.jupiter.api.Test;

class PiiMaskerTest {

    private final PiiMasker masker = new PiiMasker();

    private static Detection pii(String subtype, int start, int end) {
        return new Detection("regex-pii", 1, FindingCategory.PII, subtype,
                             new Segment(Source.UNKNOWN, Direction.OUTBOUND, "", "req:$.x"), start, end, 1.0);
    }

    @Test
    void previewOf40CharTokenIsFourCharPrefixAndLength() {
        assertEquals("abcd\u2026(40 chars)", masker.preview("abcd" + "x".repeat(36), "github_token"));
    }

    @Test
    void previewPrefixScalesDownForShortValues() {
        assertEquals("12\u2026(11 chars)", masker.preview("123-45-6789", "us_ssn"));
        assertEquals("a\u2026(7 chars)", masker.preview("abcdefg", "email"));
        assertEquals("\u2026(3 chars)", masker.preview("abc", "email"));
        assertEquals("\u2026(0 chars)", masker.preview("", "email"));
    }

    @Test
    void previewCountsCodePoints() {
        final String emoji = "\uD83D\uDE00";
        assertEquals(emoji.repeat(2) + "\u2026(8 chars)", masker.preview(emoji.repeat(8), "email"));
    }

    @Test
    void previewOfPrivateKeyAndJwtHasNoPrefix() {
        assertEquals("\u2026(40 chars)", masker.preview("x".repeat(40), "private_key_block"));
        assertEquals("\u2026(40 chars)", masker.preview("x".repeat(40), "jwt"));
    }

    @Test
    void masksSpansWithTheirSubtype() {
        assertEquals("mail [EMAIL] or call [PHONE].",
                     masker.maskSpans("mail a@b.example or call 555-0100.",
                                      List.of(pii("phone", 25, 33), pii("email", 5, 16))));
    }

    @Test
    void overlappingSpansMergeUnderTheFirstSubtype() {
        assertEquals("x [JWT] y", masker.maskSpans("x 0123456789 y", List.of(pii("jwt", 2, 9), pii("phone", 5, 12))));
        assertEquals("x [EMAIL] y", masker.maskSpans("x 0123456789 y", List.of(pii("phone", 4, 8), pii("email", 2, 12))));
    }

    @Test
    void noSpansLeavesTextUnchanged() {
        assertEquals("plain", masker.maskSpans("plain", List.of()));
    }

    @Test
    void rejectsSpansOutsideTheText() {
        assertThrows(IllegalArgumentException.class, () -> masker.maskSpans("short", List.of(pii("email", 2, 9))));
    }
}
