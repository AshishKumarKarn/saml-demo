package com.example.saml.idp.web;

import com.example.saml.idp.config.IdpProperties;
import com.example.saml.idp.credential.SigningCredential;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Publishes the IdP's SAML 2.0 <b>metadata</b> ({@code GET /idp/metadata}).
 *
 * <p>Metadata is how a SAML peer learns to trust this IdP without out-of-band configuration: it
 * advertises the {@code entityID}, the Single Sign-On endpoint + binding, and — most importantly —
 * the X.509 <b>signing certificate</b> the SP must use to verify assertions.
 */
@RestController
public class MetadataController {

    private final IdpProperties properties;
    private final SigningCredential credential;

    public MetadataController(IdpProperties properties, SigningCredential credential) {
        this.properties = properties;
        this.credential = credential;
    }

    @GetMapping(value = "/idp/metadata", produces = MediaType.APPLICATION_XML_VALUE)
    public String metadata() {
        return """
                <?xml version="1.0" encoding="UTF-8"?>
                <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                                     xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                                     entityID="%s">
                  <md:IDPSSODescriptor WantAuthnRequestsSigned="false"
                                       protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                    <md:KeyDescriptor use="signing">
                      <ds:KeyInfo>
                        <ds:X509Data>
                          <ds:X509Certificate>%s</ds:X509Certificate>
                        </ds:X509Data>
                      </ds:KeyInfo>
                    </md:KeyDescriptor>
                    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified</md:NameIDFormat>
                    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                                            Location="%s"/>
                  </md:IDPSSODescriptor>
                </md:EntityDescriptor>
                """.formatted(properties.getEntityId(), credential.getCertificateBase64(), properties.getSsoUrl());
    }
}
