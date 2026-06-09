package com.example.saml.idp.credential;

import com.example.saml.idp.config.IdpProperties;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.stereotype.Component;

import java.io.InputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Base64;

/**
 * Loads the IdP's RSA signing key and certificate from the configured PKCS#12 keystore.
 *
 * <p>The {@link PrivateKey} signs assertions; the {@link X509Certificate} is published (in metadata
 * and inside each signature's {@code <KeyInfo>}) so the SP can verify them. In a real deployment this
 * private key is the IdP's most sensitive secret.
 */
@Component
public class SigningCredential {

    private static final Logger log = LoggerFactory.getLogger(SigningCredential.class);

    private final IdpProperties properties;
    private final ResourceLoader resourceLoader;

    private PrivateKey privateKey;
    private X509Certificate certificate;

    public SigningCredential(IdpProperties properties, ResourceLoader resourceLoader) {
        this.properties = properties;
        this.resourceLoader = resourceLoader;
    }

    @PostConstruct
    void load() throws Exception {
        Resource resource = resourceLoader.getResource(properties.getKeystore());
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = resource.getInputStream()) {
            keyStore.load(in, properties.getKeystorePassword().toCharArray());
        }
        this.privateKey = (PrivateKey) keyStore.getKey(
                properties.getKeyAlias(), properties.getKeyPassword().toCharArray());
        this.certificate = (X509Certificate) keyStore.getCertificate(properties.getKeyAlias());
        log.info("Loaded IdP signing credential: subject={} serial={}",
                certificate.getSubjectX500Principal(), certificate.getSerialNumber());
    }

    public PrivateKey getPrivateKey() {
        return privateKey;
    }

    public X509Certificate getCertificate() {
        return certificate;
    }

    /** The certificate as a bare base64 DER string (no PEM header), as embedded in SAML XML. */
    public String getCertificateBase64() {
        try {
            return Base64.getEncoder().encodeToString(certificate.getEncoded());
        } catch (Exception e) {
            throw new IllegalStateException("Cannot encode certificate", e);
        }
    }
}
