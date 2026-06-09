package com.example.saml.idp;

import com.example.saml.idp.config.IdpProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

/**
 * Entry point for the demo SAML 2.0 <b>Identity Provider</b> (IdP).
 *
 * <p>The IdP authenticates end users and issues digitally-signed SAML <em>assertions</em> that vouch
 * for their identity. This implementation deliberately avoids OpenSAML / Spring Security SAML so that
 * every step of the Web Browser SSO profile — parsing the {@code AuthnRequest}, building and signing
 * the {@code Response}, and POSTing it back to the SP — is written out in plain, readable code.
 *
 * <p>Runs on port 9000. See {@link IdpProperties} for the configurable settings.
 */
@SpringBootApplication
@EnableConfigurationProperties(IdpProperties.class)
public class IdpApplication {

    public static void main(String[] args) {
        SpringApplication.run(IdpApplication.class, args);
    }
}
