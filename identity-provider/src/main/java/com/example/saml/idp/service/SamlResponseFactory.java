package com.example.saml.idp.service;

import com.example.saml.idp.config.IdpProperties;
import com.example.saml.idp.credential.SigningCredential;
import com.example.saml.idp.model.SamlUser;
import com.example.saml.idp.xml.AssertionSigner;
import com.example.saml.idp.xml.XmlSupport;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

/**
 * Builds and signs the SAML {@code <Response>} returned to the SP after a successful login.
 *
 * <p>The response carries exactly one {@code <Assertion>} containing:
 * <ul>
 *   <li>a {@code <Subject>} naming the user, with a <b>bearer</b> {@code <SubjectConfirmation>} bound
 *       to the SP's ACS URL and the original request ID ({@code InResponseTo});</li>
 *   <li>{@code <Conditions>} with a {@code NotBefore}/{@code NotOnOrAfter} validity window and an
 *       {@code <AudienceRestriction>} naming the SP — so the assertion is only usable at the intended SP;</li>
 *   <li>an {@code <AuthnStatement>} recording how/when the user authenticated;</li>
 *   <li>an {@code <AttributeStatement>} releasing the user's display name and email.</li>
 * </ul>
 * The assertion (not the response envelope) is signed by {@link AssertionSigner}.
 */
@Service
public class SamlResponseFactory {

    private static final String SAMLP_NS = "urn:oasis:names:tc:SAML:2.0:protocol";
    private static final String SAML_NS = "urn:oasis:names:tc:SAML:2.0:assertion";

    private final IdpProperties properties;
    private final SigningCredential credential;
    private final AssertionSigner signer;

    public SamlResponseFactory(IdpProperties properties, SigningCredential credential, AssertionSigner signer) {
        this.properties = properties;
        this.credential = credential;
        this.signer = signer;
    }

    /** The serialized, signed response plus the IDs it minted (handy for logging/inspection). */
    public record SignedResponse(String xml, String responseId, String assertionId) {
    }

    /**
     * Produces a signed {@code <Response>} for the given user and SP.
     *
     * @param user         the authenticated user
     * @param spEntityId   the validated SP entityID (becomes the assertion {@code <Audience>})
     * @param acsUrl       the SP's Assertion Consumer Service URL (the response {@code Destination})
     * @param inResponseTo the {@code ID} of the AuthnRequest this answers, or {@code null} for IdP-initiated
     */
    public SignedResponse build(SamlUser user, String spEntityId, String acsUrl, String inResponseTo) {
        Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Instant notBefore = now.minusSeconds(properties.getClockSkewSeconds());
        Instant notOnOrAfter = now.plusSeconds(properties.getAssertionTtlSeconds());

        String responseId = "_" + UUID.randomUUID().toString().replace("-", "");
        String assertionId = "_" + UUID.randomUUID().toString().replace("-", "");
        String sessionIndex = "_" + UUID.randomUUID().toString().replace("-", "");
        String issuer = properties.getEntityId();
        String inResponseToAttr = inResponseTo == null ? "" : " InResponseTo=\"" + xml(inResponseTo) + "\"";

        String responseXml = """
                <samlp:Response xmlns:samlp="%s" xmlns:saml="%s" \
                ID="%s" Version="2.0" IssueInstant="%s" Destination="%s"%s>
                  <saml:Issuer>%s</saml:Issuer>
                  <samlp:Status>
                    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
                  </samlp:Status>
                  <saml:Assertion ID="%s" Version="2.0" IssueInstant="%s">
                    <saml:Issuer>%s</saml:Issuer>
                    <saml:Subject>
                      <saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified">%s</saml:NameID>
                      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
                        <saml:SubjectConfirmationData NotOnOrAfter="%s" Recipient="%s"%s/>
                      </saml:SubjectConfirmation>
                    </saml:Subject>
                    <saml:Conditions NotBefore="%s" NotOnOrAfter="%s">
                      <saml:AudienceRestriction>
                        <saml:Audience>%s</saml:Audience>
                      </saml:AudienceRestriction>
                    </saml:Conditions>
                    <saml:AuthnStatement AuthnInstant="%s" SessionIndex="%s">
                      <saml:AuthnContext>
                        <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>
                      </saml:AuthnContext>
                    </saml:AuthnStatement>
                    <saml:AttributeStatement>
                      <saml:Attribute Name="displayName" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
                        <saml:AttributeValue>%s</saml:AttributeValue>
                      </saml:Attribute>
                      <saml:Attribute Name="email" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
                        <saml:AttributeValue>%s</saml:AttributeValue>
                      </saml:Attribute>
                    </saml:AttributeStatement>
                  </saml:Assertion>
                </samlp:Response>
                """.formatted(
                SAMLP_NS, SAML_NS,
                responseId, now.toString(), xml(acsUrl), inResponseToAttr,
                xml(issuer),
                assertionId, now.toString(),
                xml(issuer),
                xml(user.username()),
                notOnOrAfter.toString(), xml(acsUrl), inResponseToAttr,
                notBefore.toString(), notOnOrAfter.toString(),
                xml(spEntityId),
                now.toString(), sessionIndex,
                xml(user.displayName()),
                xml(user.email()));

        // Parse, locate the <Assertion>, sign it, and serialize the whole document back out.
        Document document = XmlSupport.parse(responseXml);
        Element assertion = (Element) document.getElementsByTagNameNS(SAML_NS, "Assertion").item(0);
        signer.signAssertion(document, assertion);
        String signedXml = XmlSupport.serialize(document);

        return new SignedResponse(signedXml, responseId, assertionId);
    }

    /** Minimal XML attribute/text escaping for the values we interpolate. */
    private static String xml(String value) {
        return value
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;");
    }
}
