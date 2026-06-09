package com.example.saml.sp.web;

import com.example.saml.sp.config.SpProperties;
import com.example.saml.sp.xml.AuthnRequestFactory;
import com.example.saml.sp.xml.SamlCodec;
import jakarta.servlet.http.HttpSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.view.RedirectView;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

/**
 * Initiates SP-initiated SSO ({@code GET /login}).
 *
 * <p>Builds an {@code <AuthnRequest>}, remembers its {@code ID} in the session (to later match the
 * response's {@code InResponseTo}), then redirects the browser to the IdP's SSO endpoint using the
 * HTTP-Redirect binding (DEFLATE + Base64 + URL-encode). {@code RelayState} carries the URL to return
 * to after login.
 */
@Controller
public class LoginController {

    private static final Logger log = LoggerFactory.getLogger(LoginController.class);

    /** Session attribute holding the in-flight AuthnRequest ID. */
    public static final String AUTHN_REQUEST_ID = "authnRequestId";

    private final AuthnRequestFactory authnRequestFactory;
    private final SpProperties properties;

    public LoginController(AuthnRequestFactory authnRequestFactory, SpProperties properties) {
        this.authnRequestFactory = authnRequestFactory;
        this.properties = properties;
    }

    @GetMapping("/login")
    public RedirectView login(@RequestParam(value = "returnTo", defaultValue = "/profile") String returnTo,
                              HttpSession session) {
        AuthnRequestFactory.AuthnRequest request = authnRequestFactory.create();
        session.setAttribute(AUTHN_REQUEST_ID, request.requestId());
        log.debug("Starting SSO; AuthnRequest id={}", request.requestId());

        String encoded = SamlCodec.deflateAndBase64(request.xml());
        String url = properties.getIdpSsoUrl()
                + "?SAMLRequest=" + URLEncoder.encode(encoded, StandardCharsets.UTF_8)
                + "&RelayState=" + URLEncoder.encode(returnTo, StandardCharsets.UTF_8);
        return new RedirectView(url);
    }
}
