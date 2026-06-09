package com.example.saml.idp.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Strongly-typed binding of the {@code idp.*} settings in {@code application.yml}.
 *
 * <p>These values are the IdP's identity and crypto configuration: its {@code entityId}, the SSO
 * endpoint it advertises, assertion lifetimes, and the keystore that holds its signing key.
 */
@ConfigurationProperties(prefix = "idp")
public class IdpProperties {

    /** The IdP's SAML entityID; becomes the {@code <Issuer>} of every assertion. */
    private String entityId;

    /** The Single Sign-On URL (Redirect binding) advertised in metadata. */
    private String ssoUrl;

    /** How long an issued assertion remains valid, in seconds. */
    private int assertionTtlSeconds = 300;

    /** Clock skew allowance applied to {@code NotBefore}, in seconds. */
    private int clockSkewSeconds = 30;

    /** Location of the PKCS#12 keystore (Spring resource URI). */
    private String keystore;

    /** Keystore password. */
    private String keystorePassword;

    /** Alias of the signing key entry. */
    private String keyAlias;

    /** Password protecting the signing key entry. */
    private String keyPassword;

    public String getEntityId() {
        return entityId;
    }

    public void setEntityId(String entityId) {
        this.entityId = entityId;
    }

    public String getSsoUrl() {
        return ssoUrl;
    }

    public void setSsoUrl(String ssoUrl) {
        this.ssoUrl = ssoUrl;
    }

    public int getAssertionTtlSeconds() {
        return assertionTtlSeconds;
    }

    public void setAssertionTtlSeconds(int assertionTtlSeconds) {
        this.assertionTtlSeconds = assertionTtlSeconds;
    }

    public int getClockSkewSeconds() {
        return clockSkewSeconds;
    }

    public void setClockSkewSeconds(int clockSkewSeconds) {
        this.clockSkewSeconds = clockSkewSeconds;
    }

    public String getKeystore() {
        return keystore;
    }

    public void setKeystore(String keystore) {
        this.keystore = keystore;
    }

    public String getKeystorePassword() {
        return keystorePassword;
    }

    public void setKeystorePassword(String keystorePassword) {
        this.keystorePassword = keystorePassword;
    }

    public String getKeyAlias() {
        return keyAlias;
    }

    public void setKeyAlias(String keyAlias) {
        this.keyAlias = keyAlias;
    }

    public String getKeyPassword() {
        return keyPassword;
    }

    public void setKeyPassword(String keyPassword) {
        this.keyPassword = keyPassword;
    }
}
