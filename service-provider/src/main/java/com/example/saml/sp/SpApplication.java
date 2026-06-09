package com.example.saml.sp;

import com.example.saml.sp.config.SpProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

/**
 * Entry point for the demo SAML 2.0 <b>Service Provider</b> (SP) — the application a user is trying to
 * reach, which delegates authentication to the IdP.
 *
 * <p>It implements the SP half of the Web Browser SSO profile by hand: building the
 * {@code <AuthnRequest>}, consuming the signed {@code <Response>} at its ACS endpoint, validating the
 * assertion (signature, status, conditions, audience, subject, timing), and then establishing a local
 * session. Runs on port 8080.
 */
@SpringBootApplication
@EnableConfigurationProperties(SpProperties.class)
public class SpApplication {

    public static void main(String[] args) {
        SpringApplication.run(SpApplication.class, args);
    }
}
