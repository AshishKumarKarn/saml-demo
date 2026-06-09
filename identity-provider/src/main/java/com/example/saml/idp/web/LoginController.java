package com.example.saml.idp.web;

import com.example.saml.idp.model.RegisteredServiceProvider;
import com.example.saml.idp.model.SamlUser;
import com.example.saml.idp.service.SamlResponseFactory;
import com.example.saml.idp.store.ServiceProviderRegistry;
import com.example.saml.idp.store.UserRegistry;
import com.example.saml.idp.xml.AuthnRequestParser;
import com.example.saml.idp.xml.SamlCodec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;

import java.util.Optional;

/**
 * Processes the IdP login form ({@code POST /idp/login}).
 *
 * <p>On success it builds a signed SAML {@code <Response>} and renders an auto-submitting HTML form
 * that POSTs it to the SP's Assertion Consumer Service (the HTTP-POST binding). The SP's ACS URL is
 * always taken from the <em>registered</em> SP record — never from the request — so a forged request
 * cannot redirect assertions elsewhere.
 */
@Controller
public class LoginController {

    private static final Logger log = LoggerFactory.getLogger(LoginController.class);

    private final UserRegistry userRegistry;
    private final ServiceProviderRegistry spRegistry;
    private final AuthnRequestParser parser;
    private final SamlResponseFactory responseFactory;

    public LoginController(UserRegistry userRegistry,
                           ServiceProviderRegistry spRegistry,
                           AuthnRequestParser parser,
                           SamlResponseFactory responseFactory) {
        this.userRegistry = userRegistry;
        this.spRegistry = spRegistry;
        this.parser = parser;
        this.responseFactory = responseFactory;
    }

    @PostMapping("/idp/login")
    public String login(@RequestParam("username") String username,
                        @RequestParam("password") String password,
                        @RequestParam("SAMLRequest") String samlRequest,
                        @RequestParam(value = "RelayState", required = false) String relayState,
                        Model model) {

        // Re-derive the request context from the original encoded SAMLRequest (single source of truth).
        AuthnRequestParser.ParsedAuthnRequest request = parser.parse(SamlCodec.inflateFromBase64(samlRequest));
        RegisteredServiceProvider sp = spRegistry.findByEntityId(request.issuer())
                .orElseThrow(() -> new UnknownServiceProviderException("Unknown SP: " + request.issuer()));

        Optional<SamlUser> maybeUser = userRegistry.authenticate(username, password);
        if (maybeUser.isEmpty()) {
            // Re-show the login form with the hidden fields intact and an error message.
            model.addAttribute("samlRequest", samlRequest);
            model.addAttribute("relayState", relayState == null ? "" : relayState);
            model.addAttribute("spEntityId", request.issuer());
            model.addAttribute("error", "Invalid username or password");
            return "login";
        }
        SamlUser user = maybeUser.get();

        SamlResponseFactory.SignedResponse signed = responseFactory.build(
                user, sp.entityId(), sp.assertionConsumerServiceUrl(), request.requestId());
        log.debug("Issued signed assertion {} for user={} to SP={}",
                signed.assertionId(), user.username(), sp.entityId());

        // Render the auto-POST form back to the SP's ACS.
        model.addAttribute("acsUrl", sp.assertionConsumerServiceUrl());
        model.addAttribute("samlResponse", SamlCodec.base64(signed.xml()));
        model.addAttribute("relayState", relayState == null ? "" : relayState);
        return "post-binding";
    }

    @ResponseStatus(HttpStatus.BAD_REQUEST)
    static class UnknownServiceProviderException extends RuntimeException {
        UnknownServiceProviderException(String message) {
            super(message);
        }
    }
}
