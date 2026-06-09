package com.example.saml.sp.xml;

import org.w3c.dom.Document;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

/**
 * Small DOM helper shared by the SP's SAML code.
 *
 * <p>The parser is <b>namespace-aware</b> (mandatory for XML Signature validation) and hardened
 * against XXE by disabling DOCTYPE declarations and external entities — important here because the
 * XML being parsed arrives from the network via the user's browser.
 */
public final class XmlSupport {

    private XmlSupport() {
    }

    /** Parses XML text into a namespace-aware, XXE-hardened {@link Document}. */
    public static Document parse(String xml) {
        try {
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setNamespaceAware(true);
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            DocumentBuilder builder = dbf.newDocumentBuilder();
            return builder.parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalArgumentException("Failed to parse XML", e);
        }
    }
}
