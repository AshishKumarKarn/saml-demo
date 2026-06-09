package com.example.saml.idp.xml;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.springframework.stereotype.Component;

/**
 * Parses an inbound SAML {@code <AuthnRequest>} and pulls out the fields the IdP needs.
 *
 * <p>The SP sends this (DEFLATE+Base64 in the {@code SAMLRequest} parameter) to start SSO. We extract
 * its {@code ID} (echoed back as {@code InResponseTo}), the requesting SP's {@code <Issuer>}, and the
 * optional {@code AssertionConsumerServiceURL}. Note we treat the request's ACS URL as a <em>hint
 * only</em>: the IdP always posts to the ACS URL registered for the validated entityID.
 */
@Component
public class AuthnRequestParser {

    private static final String PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol";
    private static final String ASSERTION_NS = "urn:oasis:names:tc:SAML:2.0:assertion";

    /**
     * @param requestId            the AuthnRequest {@code ID}
     * @param issuer               the SP's entityID (the request {@code <Issuer>})
     * @param assertionConsumerUrl the requested ACS URL, or {@code null} if absent
     */
    public record ParsedAuthnRequest(String requestId, String issuer, String assertionConsumerUrl) {
    }

    /** Parses the decoded {@code <AuthnRequest>} XML. */
    public ParsedAuthnRequest parse(String xml) {
        Document doc = XmlSupport.parse(xml);
        Element root = doc.getDocumentElement();
        if (!"AuthnRequest".equals(root.getLocalName()) || !PROTOCOL_NS.equals(root.getNamespaceURI())) {
            throw new IllegalArgumentException("Not a SAML AuthnRequest");
        }

        String id = root.getAttribute("ID");
        if (id.isBlank()) {
            throw new IllegalArgumentException("AuthnRequest is missing the required ID attribute");
        }

        String acsUrl = root.getAttribute("AssertionConsumerServiceURL");

        // <saml:Issuer> identifies the SP that sent the request.
        var issuerNodes = doc.getElementsByTagNameNS(ASSERTION_NS, "Issuer");
        if (issuerNodes.getLength() == 0) {
            throw new IllegalArgumentException("AuthnRequest is missing <Issuer>");
        }
        String issuer = issuerNodes.item(0).getTextContent().trim();

        return new ParsedAuthnRequest(id, issuer, acsUrl.isBlank() ? null : acsUrl);
    }
}
