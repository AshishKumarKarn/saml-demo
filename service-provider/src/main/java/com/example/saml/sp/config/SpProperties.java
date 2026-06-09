package com.example.saml.sp.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Strongly-typed binding of the {@code sp.*} settings in {@code application.yml}.
 *
 * <p>Captures this SP's own identity ({@code entityId}, {@code acsUrl}) and everything it needs to
 * trust the IdP: the IdP's {@code entityId}, SSO URL, and signing certificate.
 */
@ConfigurationProperties(prefix = "sp")
public class SpProperties {

    /** This SP's SAML entityID. */
    private String entityId;

    /** This SP's Assertion Consumer Service URL. */
    private String acsUrl;

    /** The trusted IdP's entityID (expected assertion {@code <Issuer>}). */
    private String idpEntityId;

    /** The IdP's Single Sign-On URL (where AuthnRequests are sent). */
    private String idpSsoUrl;

    /** Location of the IdP's signing certificate, PEM (Spring resource URI). */
    private String idpCertificate;

    /** Clock skew allowance when checking assertion time-bounds, in seconds. */
    private int clockSkewSeconds = 60;

    public String getEntityId() {
        return entityId;
    }

    public void setEntityId(String entityId) {
        this.entityId = entityId;
    }

    public String getAcsUrl() {
        return acsUrl;
    }

    public void setAcsUrl(String acsUrl) {
        this.acsUrl = acsUrl;
    }

    public String getIdpEntityId() {
        return idpEntityId;
    }

    public void setIdpEntityId(String idpEntityId) {
        this.idpEntityId = idpEntityId;
    }

    public String getIdpSsoUrl() {
        return idpSsoUrl;
    }

    public void setIdpSsoUrl(String idpSsoUrl) {
        this.idpSsoUrl = idpSsoUrl;
    }

    public String getIdpCertificate() {
        return idpCertificate;
    }

    public void setIdpCertificate(String idpCertificate) {
        this.idpCertificate = idpCertificate;
    }

    public int getClockSkewSeconds() {
        return clockSkewSeconds;
    }

    public void setClockSkewSeconds(int clockSkewSeconds) {
        this.clockSkewSeconds = clockSkewSeconds;
    }
}
