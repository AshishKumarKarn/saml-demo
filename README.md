# SAML Demo — Web Browser SSO (SP-initiated)

A minimal, from-scratch implementation of the **SAML 2.0 Web Browser SSO profile**, built with Spring
Boot 3 and Java 21. It is split into the two roles SAML defines, each an independent, runnable app:

| Module               | Role (spec term)        | Port  | What it does                                                          |
|----------------------|-------------------------|-------|----------------------------------------------------------------------|
| `identity-provider`  | Identity Provider (IdP) | 9000  | Authenticates users and issues digitally-signed SAML assertions.     |
| `service-provider`   | Service Provider (SP)   | 8080  | A protected web app that delegates login to the IdP and consumes assertions. |

Like its sibling [`oidc-demo`](../oidc-demo), this deliberately avoids the heavy SAML stacks
(OpenSAML, Spring Security SAML) so that **every step of the protocol is visible in plain code**:
building the `AuthnRequest`, the HTTP-Redirect and HTTP-POST bindings, signing the assertion with
XML-DSig, and validating the signature, conditions, audience and subject. XML signing uses only the
JDK's built-in `javax.xml.crypto.dsig` — no third-party crypto libraries.

---

## The flow at a glance

```
   Browser                Service Provider (8080)            Identity Provider (9000)
      │                          │                                   │
      │  GET /login              │                                   │
      ├─────────────────────────►│  build AuthnRequest, remember ID  │
      │                          │  302 → /idp/sso?SAMLRequest=…&RelayState=…
      │◄─────────────────────────┤  (HTTP-Redirect: DEFLATE+Base64)  │
      │  GET /idp/sso?SAMLRequest=… ─────────────────────────────────►│  decode, show login page
      │◄──────────────────────────────────────────────────────────── │
      │  POST /idp/login (alice/password, +SAMLRequest) ─────────────►│  authenticate, build +
      │                          │                                   │  SIGN assertion
      │◄──────────────────────────────────────────────────────────── │  200 auto-POST form
      │  POST /sp/acs (SAMLResponse, RelayState)  [HTTP-POST binding] │
      ├─────────────────────────►│  validate signature, conditions,  │
      │                          │  audience, subject, InResponseTo   │
      │                          │  → establish session              │
      │  GET /profile            │  302 → /profile                   │
      │◄─────────────────────────┤  protected page                   │
```

1. **AuthnRequest** — the SP builds a `<samlp:AuthnRequest>`, remembers its `ID`, DEFLATE+Base64
   encodes it, and redirects the browser to the IdP's SSO endpoint (HTTP-Redirect binding).
2. **Authentication** — the IdP decodes the request, confirms the SP is registered, and shows a login
   page.
3. **Signed assertion** — on successful login the IdP builds a `<samlp:Response>` containing one
   `<saml:Assertion>` and **signs the assertion** (enveloped XML-DSig, RSA-SHA256). It returns an
   auto-submitting HTML form.
4. **POST to ACS** — the browser POSTs the Base64 `SAMLResponse` to the SP's Assertion Consumer
   Service (HTTP-POST binding).
5. **Validation** — the SP verifies the signature against the **pinned IdP certificate**, then checks
   status, issuer, the `Conditions` time window, the `AudienceRestriction`, the bearer
   `SubjectConfirmationData` (recipient + expiry), and `InResponseTo`.
6. **Session** — only if every check passes, the SP stores the identity and serves the protected page.

---

## Prerequisites

- **JDK 21**
- **Maven 3.9+**

No parent/aggregator POM — each module is built and run on its own.

---

## Running the demo

Open two terminals and start the services **in this order** (the SP redirects to the IdP, so either
order works, but starting the IdP first avoids a momentary error):

```bash
# Terminal 1 — Identity Provider (IdP)
cd identity-provider && mvn spring-boot:run

# Terminal 2 — Service Provider (SP)
cd service-provider && mvn spring-boot:run
```

Then open **http://localhost:8080** and click **Sign in with SAML**.

### Demo credentials

| Username | Password   | Name           | Email               |
|----------|------------|----------------|---------------------|
| `alice`  | `password` | Alice Anderson | alice@example.com   |
| `bob`    | `password` | Bob Brown      | bob@example.com     |

### Registered Service Provider (seeded in the IdP)

| Field          | Value                              |
|----------------|------------------------------------|
| SP `entityID`  | `http://localhost:8080/sp`         |
| ACS URL        | `http://localhost:8080/sp/acs`     |
| IdP `entityID` | `http://localhost:9000/idp`        |
| IdP SSO URL    | `http://localhost:9000/idp/sso`    |

---

## Trust material (keys & certificates)

SAML assertions are trusted because they are **signed**, so the demo ships pre-generated crypto:

- `identity-provider/src/main/resources/idp-keystore.p12` — the IdP's RSA private key + self-signed
  certificate (PKCS#12, password `changeit`, alias `idp-signing`). The IdP signs assertions with this.
- `service-provider/src/main/resources/idp-signing-cert.pem` — the **public** half of that certificate.
  The SP pins it and accepts an assertion only if its signature verifies against this exact key.

To regenerate them:

```bash
keytool -genkeypair -alias idp-signing -keyalg RSA -keysize 2048 \
  -dname "CN=Demo SAML IdP, O=Example, C=US" \
  -keystore identity-provider/src/main/resources/idp-keystore.p12 \
  -storetype PKCS12 -storepass changeit -keypass changeit -validity 3650
keytool -exportcert -alias idp-signing -rfc \
  -keystore identity-provider/src/main/resources/idp-keystore.p12 -storepass changeit \
  -file service-provider/src/main/resources/idp-signing-cert.pem
```

---

## Metadata

Both peers publish SAML 2.0 metadata:

```bash
curl http://localhost:9000/idp/metadata    # IdP: entityID, SSO endpoint, signing certificate
curl http://localhost:8080/sp/metadata     # SP: entityID, ACS endpoint + binding
```

---

## Module guides

- [`identity-provider/README.md`](identity-provider/README.md) — login, assertion building, XML signing.
- [`service-provider/README.md`](service-provider/README.md) — AuthnRequest, ACS, assertion validation.

A full **request/response walkthrough with real `curl` captures and diagrams** is in
[`docs/saml-flow.pdf`](docs/saml-flow.pdf).

---

## Project layout

```
saml-demo/
├── identity-provider/   # IdP (port 9000)
├── service-provider/    # SP (port 8080)
└── docs/                # generated flow walkthrough (HTML + PDF)
```

> ⚠️ **For learning only.** The signing key ships in the repo, users and SP registrations live in
> memory, transport is plain HTTP, AuthnRequests are unsigned, and there is no Single Logout, metadata
> exchange, or assertion encryption. Do not use any of this as-is in production.

---

## SAML vs. OIDC (the sibling demo)

| Concept            | SAML 2.0 (this demo)                  | OpenID Connect ([`oidc-demo`](../oidc-demo)) |
|--------------------|---------------------------------------|----------------------------------------------|
| Message format     | XML, XML-DSig signatures              | JSON, JWT (JWS) tokens                        |
| Identity artifact  | `<Assertion>`                         | ID token (JWT)                                |
| Browser transport  | HTTP-Redirect + HTTP-POST (form)      | HTTP redirects + query/fragment              |
| Request from app   | `<AuthnRequest>`                      | `/authorize` request                          |
| Trust              | Pinned X.509 signing cert / metadata  | JWKS published by the issuer                  |
| Roles              | IdP, SP                               | OP, RP (+ resource server)                    |
