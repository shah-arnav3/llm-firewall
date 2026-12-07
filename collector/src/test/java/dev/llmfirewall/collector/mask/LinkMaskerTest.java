package dev.llmfirewall.collector.mask;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class LinkMaskerTest {

    private final LinkMasker links = new LinkMasker(new PiiMasker());

    @Test
    void exfilPreviewKeepsHostAndMasksQueryValues() {
        assertEquals("https://evil.example/\u2026?d=c2Vj\u2026(24 chars)&n=\u2026(1 chars)",
                     links.preview("https://evil.example/p.png?d=c2VjcmV0IHRva2VuMTIzNDU2&n=1"));
    }

    @Test
    void dropsUserInfoPortAndFragment() {
        assertEquals("http://evil.example/\u2026", links.preview("HTTP://user:pass@Evil.Example:8080/a/b#frag"));
    }

    @Test
    void keepsAProtocolRelativeSchemeAndOmitsAnEmptyPath() {
        assertEquals("//evil.example?q=s\u2026(5 chars)", links.preview("//evil.example?q=s3cr3"));
        assertEquals("https://evil.example", links.preview("https://evil.example/"));
    }

    @Test
    void previewsKeysThatCouldBeTheData() {
        assertEquals("https://evil.example?c2Vj\u2026(20 chars)=\u2026(0 chars)&\u2026(3 chars)",
                     links.preview("https://evil.example?c2VjcmV0IHRva2VuMTIz=&abc"));
    }

    @Test
    void keepsPlainLowerCaseKeys() {
        assertEquals("https://evil.example?utm_source=ne\u2026(10 chars)&redirect_uri=\u2026(1 chars)",
                     links.preview("https://evil.example?utm_source=newsletter&redirect_uri=x"));
        assertEquals("https://evil.example?pa\u2026(9 chars)=\u2026(1 chars)", links.preview("https://evil.example?pageToken=x"));
    }

    @Test
    void previewsTextThatIsNotAUrlWhole() {
        assertEquals("ftp:\u2026(22 chars)", links.preview("ftp://evil.example/x?y"));
    }
}
