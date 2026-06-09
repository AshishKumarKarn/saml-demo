package com.example.saml.idp.web;

import com.example.saml.idp.store.ServiceProviderRegistry;
import com.example.saml.idp.xml.AuthnRequestParser;
import com.example.saml.idp.xml.SamlCodec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;

/**
 * The IdP <b>Single Sign-On</b> endpoint ({@code GET /idp/sso}, HTTP-Redirect binding).
 *
 * <p>The SP redirects the user's browser here with a DEFLATE+Base64 {@code SAMLRequest} (an
 * {@code <AuthnRequest>}) and an opaque {@code RelayState}. We decode and sanity-check the request,
 * confirm the requesting SP is registered, then render a login page. The original encoded request and
 * relay state are carried forward as hidden fields so they survive the {@code POST /idp/login}.
 */
@Controller
public class SingleSignOnController {

    private static final Logger log = LoggerFactory.getLogger(SingleSignOnController.class);

    private final AuthnRequestParser parser;
    private final ServiceProviderRegistry spRegistry;

    public SingleSignOnController(AuthnRequestParser parser, ServiceProviderRegistry spRegistry) {
        this.parser = parser;
        this.spRegistry = spRegistry;
    }

    @GetMapping("/idp/sso")
    public String sso(@RequestParam("SAMLRequest") String samlRequest,
                      @RequestParam(value = "RelayState", required = false) String relayState,
                      Model model) {

        String xml = SamlCodec.inflateFromBase64(samlRequest);
        AuthnRequestParser.ParsedAuthnRequest request = parser.parse(xml);

        // The requesting SP must be one we know about.
        if (spRegistry.findByEntityId(request.issuer()).isEmpty()) {
            throw new UnknownServiceProviderException("Unknown SP entityID: " + request.issuer());
        }
        log.debug("AuthnRequest id={} from SP={}", request.requestId(), request.issuer());

        // Carry the original request + relay state through the login form unchanged.
        model.addAttribute("samlRequest", samlRequest);
        model.addAttribute("relayState", relayState == null ? "" : relayState);
        model.addAttribute("spEntityId", request.issuer());
        model.addAttribute("error", null);
        return "login";
    }

    /** A request from an SP we don't recognise must be rejected outright, never answered. */
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    static class UnknownServiceProviderException extends RuntimeException {
        UnknownServiceProviderException(String message) {
            super(message);
        }
    }
}
