package com.example.saml.sp.service;

import com.example.saml.sp.config.SpProperties;
import com.example.saml.sp.model.AuthenticatedUser;
import com.example.saml.sp.xml.SignatureValidator;
import com.example.saml.sp.xml.XmlSupport;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * Validates an inbound SAML {@code <Response>} and extracts the authenticated user.
 *
 * <p>This is the security core of the SP. Order matters — cheap structural checks first, signature in
 * the middle, semantic checks last:
 * <ol>
 *   <li>parse and confirm it is a {@code <Response>} with a Success {@code <Status>};</li>
 *   <li>locate the single {@code <Assertion>} and <b>verify its signature</b> against the pinned IdP key;</li>
 *   <li>confirm the assertion {@code <Issuer>} is our trusted IdP;</li>
 *   <li>enforce {@code <Conditions>} timing and the {@code <AudienceRestriction>} (this SP);</li>
 *   <li>enforce the bearer {@code <SubjectConfirmationData>}: {@code Recipient} = our ACS, in-window,
 *       and {@code InResponseTo} = the request we issued;</li>
 *   <li>extract the {@code NameID} and attributes.</li>
 * </ol>
 */
@Service
public class SamlResponseValidator {

    private static final String SAMLP_NS = "urn:oasis:names:tc:SAML:2.0:protocol";
    private static final String SAML_NS = "urn:oasis:names:tc:SAML:2.0:assertion";
    private static final String STATUS_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success";

    private final SpProperties properties;
    private final SignatureValidator signatureValidator;

    public SamlResponseValidator(SpProperties properties, SignatureValidator signatureValidator) {
        this.properties = properties;
        this.signatureValidator = signatureValidator;
    }

    /** Thrown when any validation check fails; the message explains which one. */
    public static class ValidationException extends RuntimeException {
        public ValidationException(String message) {
            super(message);
        }
    }

    /**
     * @param responseXml      the decoded {@code <Response>} XML
     * @param expectedInResponseTo the AuthnRequest ID this SP issued (from session), or {@code null}
     * @return the validated, authenticated user
     */
    public AuthenticatedUser validate(String responseXml, String expectedInResponseTo) {
        Document doc = XmlSupport.parse(responseXml);
        Element response = doc.getDocumentElement();
        if (!"Response".equals(response.getLocalName()) || !SAMLP_NS.equals(response.getNamespaceURI())) {
            throw new ValidationException("Not a SAML Response");
        }

        // 1. Status must be Success.
        Element statusCode = firstChildNS(doc, SAMLP_NS, "StatusCode");
        if (statusCode == null || !STATUS_SUCCESS.equals(statusCode.getAttribute("Value"))) {
            throw new ValidationException("SAML status is not Success");
        }

        // 2. Exactly one assertion, and its signature must verify against the pinned IdP key.
        NodeList assertions = doc.getElementsByTagNameNS(SAML_NS, "Assertion");
        if (assertions.getLength() != 1) {
            throw new ValidationException("Expected exactly one <Assertion>, found " + assertions.getLength());
        }
        Element assertion = (Element) assertions.item(0);
        signatureValidator.verify(assertion);

        // 3. Issuer must be our trusted IdP.
        Element issuer = firstChildNS(assertion, SAML_NS, "Issuer");
        if (issuer == null || !properties.getIdpEntityId().equals(issuer.getTextContent().trim())) {
            throw new ValidationException("Assertion issuer is not the trusted IdP");
        }

        Instant now = Instant.now();
        long skew = properties.getClockSkewSeconds();

        // 4. Conditions: timing + audience.
        Element conditions = firstChildNS(assertion, SAML_NS, "Conditions");
        if (conditions == null) {
            throw new ValidationException("Assertion has no <Conditions>");
        }
        checkWindow(conditions.getAttribute("NotBefore"), conditions.getAttribute("NotOnOrAfter"), now, skew,
                "Conditions");
        if (!audienceMatches(assertion)) {
            throw new ValidationException("Assertion audience does not include this SP");
        }

        // 5. Subject confirmation (bearer): recipient, timing, InResponseTo.
        Element scd = firstChildNS(assertion, SAML_NS, "SubjectConfirmationData");
        if (scd == null) {
            throw new ValidationException("Assertion has no <SubjectConfirmationData>");
        }
        if (!properties.getAcsUrl().equals(scd.getAttribute("Recipient"))) {
            throw new ValidationException("SubjectConfirmationData Recipient is not this SP's ACS");
        }
        // bearer confirmation only carries NotOnOrAfter.
        checkWindow(null, scd.getAttribute("NotOnOrAfter"), now, skew, "SubjectConfirmationData");
        String inResponseTo = scd.getAttribute("InResponseTo");
        if (expectedInResponseTo != null && !expectedInResponseTo.equals(inResponseTo)) {
            throw new ValidationException("InResponseTo does not match the AuthnRequest we issued");
        }

        // 6. Extract identity.
        Element nameId = firstChildNS(assertion, SAML_NS, "NameID");
        if (nameId == null || nameId.getTextContent().isBlank()) {
            throw new ValidationException("Assertion has no <NameID>");
        }
        Map<String, String> attributes = extractAttributes(assertion);
        Element authnStatement = firstChildNS(assertion, SAML_NS, "AuthnStatement");
        String sessionIndex = authnStatement != null ? authnStatement.getAttribute("SessionIndex") : "";

        return new AuthenticatedUser(
                nameId.getTextContent().trim(),
                attributes.getOrDefault("displayName", ""),
                attributes.getOrDefault("email", ""),
                sessionIndex);
    }

    /** Verifies {@code now} falls within [NotBefore-skew, NotOnOrAfter+skew). NotBefore may be null. */
    private void checkWindow(String notBefore, String notOnOrAfter, Instant now, long skew, String where) {
        if (notBefore != null && !notBefore.isBlank()) {
            Instant nb = Instant.parse(notBefore);
            if (now.isBefore(nb.minusSeconds(skew))) {
                throw new ValidationException(where + " NotBefore is in the future");
            }
        }
        if (notOnOrAfter != null && !notOnOrAfter.isBlank()) {
            Instant noa = Instant.parse(notOnOrAfter);
            if (!now.isBefore(noa.plusSeconds(skew))) {
                throw new ValidationException(where + " NotOnOrAfter has passed (assertion expired)");
            }
        }
    }

    private boolean audienceMatches(Element assertion) {
        NodeList audiences = assertion.getElementsByTagNameNS(SAML_NS, "Audience");
        for (int i = 0; i < audiences.getLength(); i++) {
            if (properties.getEntityId().equals(audiences.item(i).getTextContent().trim())) {
                return true;
            }
        }
        return false;
    }

    private Map<String, String> extractAttributes(Element assertion) {
        Map<String, String> result = new HashMap<>();
        NodeList attrs = assertion.getElementsByTagNameNS(SAML_NS, "Attribute");
        for (int i = 0; i < attrs.getLength(); i++) {
            Element attr = (Element) attrs.item(i);
            String name = attr.getAttribute("Name");
            Element value = firstChildNS(attr, SAML_NS, "AttributeValue");
            if (value != null) {
                result.put(name, value.getTextContent().trim());
            }
        }
        return result;
    }

    /** Returns the first descendant element with the given namespace + local name, or {@code null}. */
    private Element firstChildNS(Object scope, String ns, String localName) {
        NodeList nodes = scope instanceof Document d
                ? d.getElementsByTagNameNS(ns, localName)
                : ((Element) scope).getElementsByTagNameNS(ns, localName);
        return nodes.getLength() > 0 ? (Element) nodes.item(0) : null;
    }
}
