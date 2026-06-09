# Identity Provider (IdP)

The **SAML 2.0 Identity Provider** for the demo. It authenticates users and issues digitally-signed
SAML assertions that vouch for their identity. Hand-rolled (no OpenSAML) so the protocol is explicit.

- **Port:** `9000`
- **entityID:** `http://localhost:9000/idp`
- **Signing:** RSA / RS256 enveloped XML-DSig, key loaded from a PKCS#12 keystore.

---

## Endpoints

| Method | Path             | Binding        | Purpose                                                              |
|--------|------------------|----------------|----------------------------------------------------------------------|
| `GET`  | `/idp/metadata`  | —              | SAML metadata: entityID, SSO endpoint, signing certificate.          |
| `GET`  | `/idp/sso`       | HTTP-Redirect  | Single Sign-On endpoint: decode the `AuthnRequest`, show login page. |
| `POST` | `/idp/login`     | —              | Authenticate the user; return an auto-POST form with the signed Response. |

### `/idp/sso` (GET)

Receives `SAMLRequest` (DEFLATE+Base64 `<AuthnRequest>`) and an opaque `RelayState`. It inflates and
parses the request, confirms the requesting SP's `<Issuer>` is registered, and renders the login page.
The original encoded request and relay state are carried forward as hidden form fields.

### `/idp/login` (POST)

Verifies the submitted credentials. On success it builds a `<samlp:Response>` with a single signed
`<saml:Assertion>` and renders an auto-submitting form that POSTs `SAMLResponse` + `RelayState` to the
SP's ACS. **The ACS URL is taken from the registered SP record, never from the request**, so a forged
request cannot redirect assertions elsewhere.

---

## What the signed assertion contains

```
<saml:Assertion ID="_…" IssueInstant="…">
  <saml:Issuer>http://localhost:9000/idp</saml:Issuer>
  <ds:Signature> … RSA-SHA256, exclusive-c14n, X509 cert in KeyInfo … </ds:Signature>
  <saml:Subject>
    <saml:NameID>alice</saml:NameID>
    <saml:SubjectConfirmation Method="…:bearer">
      <saml:SubjectConfirmationData NotOnOrAfter="…" Recipient="<ACS>" InResponseTo="<reqID>"/>
    </saml:SubjectConfirmation>
  </saml:Subject>
  <saml:Conditions NotBefore="…" NotOnOrAfter="…">
    <saml:AudienceRestriction><saml:Audience>http://localhost:8080/sp</saml:Audience></saml:AudienceRestriction>
  </saml:Conditions>
  <saml:AuthnStatement AuthnInstant="…" SessionIndex="…"> … </saml:AuthnStatement>
  <saml:AttributeStatement>
    <saml:Attribute Name="displayName"><saml:AttributeValue>Alice Anderson</saml:AttributeValue></saml:Attribute>
    <saml:Attribute Name="email"><saml:AttributeValue>alice@example.com</saml:AttributeValue></saml:Attribute>
  </saml:AttributeStatement>
</saml:Assertion>
```

The `<ds:Signature>` is **enveloped** (it lives inside the element it signs), uses **exclusive
canonicalization** and **RSA-SHA256**, and embeds the signing certificate in `<KeyInfo><X509Data>`.

---

## Seeded data

**Users** (`UserRegistry`):

| username | password   | displayName    | email             |
|----------|------------|----------------|-------------------|
| `alice`  | `password` | Alice Anderson | alice@example.com |
| `bob`    | `password` | Bob Brown      | bob@example.com   |

**Service Providers** (`ServiceProviderRegistry`):

| entityID                   | ACS URL                          |
|----------------------------|----------------------------------|
| `http://localhost:8080/sp` | `http://localhost:8080/sp/acs`   |

---

## Key source files

```
idp/
├── web/
│   ├── MetadataController.java        # GET /idp/metadata
│   ├── SingleSignOnController.java    # GET /idp/sso  (parse AuthnRequest)
│   └── LoginController.java           # POST /idp/login (issue signed Response)
├── service/SamlResponseFactory.java   # assembles <Response> + <Assertion>
├── xml/
│   ├── AuthnRequestParser.java        # extract issuer / ACS / ID from the request
│   ├── AssertionSigner.java           # enveloped XML-DSig (RSA-SHA256, exc-c14n)
│   ├── SamlCodec.java                 # DEFLATE/INFLATE + Base64 for the bindings
│   └── XmlSupport.java                # namespace-aware, XXE-hardened DOM helpers
├── credential/SigningCredential.java  # loads the PKCS#12 signing key + cert
├── store/                             # in-memory users + registered SPs
├── model/                             # SamlUser, RegisteredServiceProvider
└── config/IdpProperties.java          # binds the `idp.*` settings
```

---

## Configuration (`application.yml`)

```yaml
server:
  port: 9000
idp:
  entity-id: http://localhost:9000/idp
  sso-url: http://localhost:9000/idp/sso
  assertion-ttl-seconds: 300
  clock-skew-seconds: 30
  keystore: classpath:idp-keystore.p12
  keystore-password: changeit
  key-alias: idp-signing
  key-password: changeit
```

---

## Run

```bash
mvn spring-boot:run
```

The IdP signs assertions with the key in `src/main/resources/idp-keystore.p12`; the SP validates them
against the matching public certificate it ships (`idp-signing-cert.pem`).
