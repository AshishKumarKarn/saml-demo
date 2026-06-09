package com.example.saml.sp.xml;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterOutputStream;

/**
 * Encoding helpers for the two SAML bindings used in this demo.
 *
 * <ul>
 *   <li><b>HTTP-Redirect</b> ({@code AuthnRequest}): raw-DEFLATE, then Base64, then URL-encode into
 *       the {@code SAMLRequest} query parameter.</li>
 *   <li><b>HTTP-POST</b> ({@code Response}): plain Base64 in a hidden form field.</li>
 * </ul>
 */
public final class SamlCodec {

    private SamlCodec() {
    }

    /** DEFLATE + Base64 — the SAMLRequest value for the Redirect binding. */
    public static String deflateAndBase64(String xml) {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            Deflater deflater = new Deflater(Deflater.DEFLATED, true); // raw DEFLATE, no zlib header
            try (DeflaterOutputStream dos = new DeflaterOutputStream(baos, deflater)) {
                dos.write(xml.getBytes(StandardCharsets.UTF_8));
            }
            deflater.end();
            return Base64.getEncoder().encodeToString(baos.toByteArray());
        } catch (Exception e) {
            throw new IllegalStateException("Failed to deflate SAML message", e);
        }
    }

    /** Base64 decode then INFLATE — reverses {@link #deflateAndBase64(String)}. */
    public static String inflateFromBase64(String value) {
        try {
            byte[] compressed = Base64.getDecoder().decode(value);
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            Inflater inflater = new Inflater(true);
            try (InflaterOutputStream ios = new InflaterOutputStream(baos, inflater)) {
                ios.write(compressed);
            }
            inflater.end();
            return baos.toString(StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to inflate SAML message", e);
        }
    }

    /** Plain Base64 — the SAMLResponse value for the POST binding. */
    public static String base64(String xml) {
        return Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8));
    }

    /** Plain Base64 decode — reverses {@link #base64(String)}. */
    public static String fromBase64(String value) {
        return new String(Base64.getDecoder().decode(value), StandardCharsets.UTF_8);
    }
}
