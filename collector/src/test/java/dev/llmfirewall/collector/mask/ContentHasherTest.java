package dev.llmfirewall.collector.mask;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class ContentHasherTest {

    private final ContentHasher hasher = new ContentHasher();

    @Test
    void hashIsSha256OfUtf8AsLowerHex() {
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hasher.sha256Hex("abc"));
    }

    @Test
    void composedAndDecomposedTextHashTheSame() {
        assertEquals(hasher.sha256Hex("caf\u00E9"), hasher.sha256Hex("cafe\u0301"));
    }
}
