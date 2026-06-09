package com.example.saml.sp.model;

import java.io.Serializable;

/**
 * The authenticated identity the SP extracts from a validated assertion and stores in the session.
 *
 * @param nameId       the assertion {@code <NameID>} — the user's stable identifier
 * @param displayName  released {@code displayName} attribute
 * @param email        released {@code email} attribute
 * @param sessionIndex the IdP {@code SessionIndex} (useful for single logout)
 */
public record AuthenticatedUser(String nameId, String displayName, String email, String sessionIndex)
        implements Serializable {
}
