package com.example.saml.sp.web;

import com.example.saml.sp.config.SpProperties;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Publishes the SP's SAML 2.0 <b>metadata</b> ({@code GET /sp/metadata}).
 *
 * <p>An IdP administrator would import this to register the SP: it declares the SP's {@code entityID}
 * and its Assertion Consumer Service endpoint + binding (HTTP-POST). This demo SP does not sign its
 * AuthnRequests, so no certificate is advertised.
 */
@RestController
public class MetadataController {

    private final SpProperties properties;

    public MetadataController(SpProperties properties) {
        this.properties = properties;
    }

    @GetMapping(value = "/sp/metadata", produces = MediaType.APPLICATION_XML_VALUE)
    public String metadata() {
        return """
                <?xml version="1.0" encoding="UTF-8"?>
                <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                                     entityID="%s">
                  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true"
                                      protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
                    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified</md:NameIDFormat>
                    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                                                 Location="%s" index="0" isDefault="true"/>
                  </md:SPSSODescriptor>
                </md:EntityDescriptor>
                """.formatted(properties.getEntityId(), properties.getAcsUrl());
    }
}
