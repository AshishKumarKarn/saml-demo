package com.example.saml.sp.xml;

import com.example.saml.sp.config.SpProperties;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;

/**
 * Builds the SAML {@code <AuthnRequest>} the SP sends to start SSO.
 *
 * <p>The request names this SP (its {@code <Issuer>} and {@code AssertionConsumerServiceURL}) and
 * carries a freshly-generated {@code ID}. That ID is stored in the user's session and later matched
 * against the assertion's {@code InResponseTo}, which ties the response to a request this SP actually
 * made (replay / injection protection).
 */
@Component
public class AuthnRequestFactory {

    private static final String SAMLP_NS = "urn:oasis:names:tc:SAML:2.0:protocol";
    private static final String SAML_NS = "urn:oasis:names:tc:SAML:2.0:assertion";

    private final SpProperties properties;

    public AuthnRequestFactory(SpProperties properties) {
        this.properties = properties;
    }

    /** A built request: the raw XML plus the {@code ID} the caller should remember. */
    public record AuthnRequest(String xml, String requestId) {
    }

    public AuthnRequest create() {
        String requestId = "_" + UUID.randomUUID().toString().replace("-", "");
        String issueInstant = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();

        String xml = """
                <samlp:AuthnRequest xmlns:samlp="%s" xmlns:saml="%s" \
                ID="%s" Version="2.0" IssueInstant="%s" \
                Destination="%s" \
                ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" \
                AssertionConsumerServiceURL="%s">
                  <saml:Issuer>%s</saml:Issuer>
                  <samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified" AllowCreate="true"/>
                </samlp:AuthnRequest>
                """.formatted(
                SAMLP_NS, SAML_NS,
                requestId, issueInstant,
                properties.getIdpSsoUrl(),
                properties.getAcsUrl(),
                properties.getEntityId());

        return new AuthnRequest(xml, requestId);
    }
}
