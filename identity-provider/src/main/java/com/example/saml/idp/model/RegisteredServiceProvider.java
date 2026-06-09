package com.example.saml.idp.model;

/**
 * A Service Provider the IdP is willing to issue assertions for.
 *
 * <p>A production IdP would load these from SP metadata. Here we seed one entry that matches the
 * {@code service-provider} project.
 *
 * @param entityId       the SP's SAML entityID; must match the {@code <Issuer>} of its AuthnRequest
 *                       and becomes the assertion's {@code <Audience>}
 * @param assertionConsumerServiceUrl where the signed Response is POSTed back (the SP's ACS URL)
 */
public record RegisteredServiceProvider(String entityId, String assertionConsumerServiceUrl) {
}
