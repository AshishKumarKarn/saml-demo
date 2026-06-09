package com.example.saml.sp.credential;

import com.example.saml.sp.config.SpProperties;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.stereotype.Component;

import java.io.InputStream;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

/**
 * Holds the IdP's trusted signing certificate.
 *
 * <p>This is the SP's trust anchor: the SP accepts an assertion only if its XML signature verifies
 * against <em>this exact</em> certificate's public key. Loading it once at startup (from a PEM shipped
 * with the SP) means signature checks need no network call to the IdP.
 */
@Component
public class IdpTrust {

    private static final Logger log = LoggerFactory.getLogger(IdpTrust.class);

    private final SpProperties properties;
    private final ResourceLoader resourceLoader;

    private X509Certificate certificate;

    public IdpTrust(SpProperties properties, ResourceLoader resourceLoader) {
        this.properties = properties;
        this.resourceLoader = resourceLoader;
    }

    @PostConstruct
    void load() throws Exception {
        Resource resource = resourceLoader.getResource(properties.getIdpCertificate());
        try (InputStream in = resource.getInputStream()) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            this.certificate = (X509Certificate) cf.generateCertificate(in);
        }
        log.info("Loaded trusted IdP certificate: subject={} serial={}",
                certificate.getSubjectX500Principal(), certificate.getSerialNumber());
    }

    public X509Certificate getCertificate() {
        return certificate;
    }

    public PublicKey getPublicKey() {
        return certificate.getPublicKey();
    }
}
