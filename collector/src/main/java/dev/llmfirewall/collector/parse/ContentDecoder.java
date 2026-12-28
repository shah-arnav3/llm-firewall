package dev.llmfirewall.collector.parse;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.zip.GZIPInputStream;
import com.github.luben.zstd.ZstdIOException;
import com.github.luben.zstd.ZstdInputStreamNoFinalizer;
import org.brotli.dec.BrotliInputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

/**
 * Undoes Content-Encoding: the proxy captures bodies still encoded. Supported codings
 * are identity, gzip (and x-gzip), deflate (zlib-wrapped as the RFC says, or raw as
 * some servers send it), br and zstd. Stacked codings ({@code gzip, deflate}) are undone in
 * reverse header order. Coding names ignore case.
 *
 * <p>Each decoding step stops at {@code maxDecodedBytes}, so a decompression bomb cannot
 * exhaust memory; the prefix is returned with {@code truncated} set. A stream that ends
 * early, as a capped capture usually does, gives what was decoded with {@code incomplete}
 * set. The br decoder cannot tell a stream that ends early from a corrupt one, so a
 * truncated br body fails with {@code decode:corrupt}; the capture's own truncated flag
 * tells the two apart.
 *
 * <p>zstd is decoded by a native library. If it cannot load, for example because its
 * extracted copy was deleted or blocked, a zstd body fails with {@code decode:unavailable}
 * instead of the error escaping and stopping the thread that reads captures.
 */
public final class ContentDecoder {

    /** The decoded body. {@code truncated}: cut at the cap. {@code incomplete}: the encoded input ended mid-stream. */
    public record Decoded(byte[] data, boolean truncated, boolean incomplete) {}

    /** Opens a zstd decoding stream; it may throw a LinkageError if the native library cannot load. */
    interface ZstdStreams {
        InputStream open(InputStream in) throws IOException;
    }

    private final int maxDecodedBytes;
    private final ZstdStreams zstd;

    /** @throws IllegalArgumentException if {@code maxDecodedBytes} is not positive */
    public ContentDecoder(int maxDecodedBytes) {
        this(maxDecodedBytes, ZstdInputStreamNoFinalizer::new);
    }

    /** Tests only: decodes zstd with the given streams. */
    ContentDecoder(int maxDecodedBytes, ZstdStreams zstd) {
        if (maxDecodedBytes <= 0) {
            throw new IllegalArgumentException("maxDecodedBytes must be positive: " + maxDecodedBytes);
        }
        this.maxDecodedBytes = maxDecodedBytes;
        this.zstd = zstd;
    }

    /**
     * @param contentEncoding the raw header value, or null for identity
     * @throws ParseException {@code decode:unsupported} for a coding not listed above,
     *     {@code decode:corrupt} for input that is not valid in its coding, or
     *     {@code decode:unavailable} for zstd when its native library cannot load
     */
    public Decoded decode(byte[] body, String contentEncoding) throws ParseException {
        final List<String> codings = codings(contentEncoding);
        byte[] data = body;
        boolean truncated = false;
        boolean incomplete = false;
        for (int i = codings.size() - 1; i >= 0; i--) {
            final Decoded step = decodeOne(codings.get(i), data);
            data = step.data();
            truncated |= step.truncated();
            incomplete |= step.incomplete();
        }
        if (codings.isEmpty() && data.length > maxDecodedBytes) {
            return new Decoded(Arrays.copyOf(data, maxDecodedBytes), true, false);
        }
        return new Decoded(data, truncated, incomplete);
    }

    private static List<String> codings(String header) {
        final List<String> out = new ArrayList<>();
        if (header == null) {
            return out;
        }
        for (String part : header.split(",")) {
            final String coding = part.trim().toLowerCase(Locale.ROOT);
            if (!coding.isEmpty() && !coding.equals("identity")) {
                out.add(coding);
            }
        }
        return out;
    }

    private Decoded decodeOne(String coding, byte[] data) throws ParseException {
        final ByteArrayInputStream in = new ByteArrayInputStream(data);
        final Inflater inflater = coding.equals("deflate") ? new Inflater(!isZlibHeader(data)) : null;
        try (InputStream decoded = switch (coding) {
                case "gzip", "x-gzip" -> new GZIPInputStream(in);
                case "deflate" -> new InflaterInputStream(in, inflater);
                case "br" -> new BrotliInputStream(in);
                case "zstd" -> new TruncationAsEof(zstd.open(in));
                default -> throw new ParseException("decode:unsupported");
            }) {
            return readCapped(decoded);
        } catch (EOFException e) {
            return new Decoded(new byte[0], false, true);  // Too short even for the gzip header.
        } catch (IOException e) {
            throw new ParseException("decode:corrupt");
        } catch (LinkageError e) {
            throw new ParseException("decode:unavailable");
        } finally {
            if (inflater != null) {
                inflater.end();
            }
        }
    }

    /** Reports zstd-jni's "Truncated source", input that ends mid-frame, as the EOFException the other codings throw. */
    private static final class TruncationAsEof extends FilterInputStream {
        TruncationAsEof(InputStream in) {
            super(in);
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            try {
                return super.read(b, off, len);
            } catch (ZstdIOException e) {
                if ("Truncated source".equals(e.getMessage())) {
                    throw new EOFException(e.getMessage());
                }
                throw e;
            }
        }
    }

    /** RFC 1950: compression method 8, and the first two bytes are a multiple of 31. */
    private static boolean isZlibHeader(byte[] data) {
        return data.length >= 2 && (data[0] & 0x0f) == 8 && (((data[0] & 0xff) << 8) | (data[1] & 0xff)) % 31 == 0;
    }

    /** Reads at most one byte past the cap. @throws IOException for corrupt input */
    private Decoded readCapped(InputStream in) throws IOException {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        final byte[] buffer = new byte[8192];
        try {
            int n;
            while ((n = in.read(buffer, 0, Math.min(buffer.length, maxDecodedBytes + 1 - out.size()))) >= 0) {
                out.write(buffer, 0, n);
                if (out.size() > maxDecodedBytes) {
                    return new Decoded(Arrays.copyOf(out.toByteArray(), maxDecodedBytes), true, false);
                }
            }
            return new Decoded(out.toByteArray(), false, false);
        } catch (EOFException e) {
            return new Decoded(out.toByteArray(), false, true);
        }
    }
}
