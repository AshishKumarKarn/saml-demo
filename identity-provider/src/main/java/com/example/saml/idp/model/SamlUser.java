package com.example.saml.idp.model;

/**
 * A demo end user the IdP can authenticate.
 *
 * <p>The {@code username} doubles as the assertion {@code NameID}. {@code displayName} and
 * {@code email} are released to the SP as attributes after a successful login.
 *
 * @param username    login name and SAML NameID
 * @param password    plaintext password (demo only — never do this in production)
 * @param displayName human-friendly name, released as the {@code displayName} attribute
 * @param email       email address, released as the {@code email} attribute
 */
public record SamlUser(String username, String password, String displayName, String email) {
}
