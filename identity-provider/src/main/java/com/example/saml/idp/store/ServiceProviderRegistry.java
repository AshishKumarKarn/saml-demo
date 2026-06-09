package com.example.saml.idp.store;

import com.example.saml.idp.model.RegisteredServiceProvider;
import org.springframework.stereotype.Repository;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory registry of trusted Service Providers.
 *
 * <p>Seeds the single demo SP matching the {@code service-provider} project. The IdP refuses to issue
 * assertions for an unknown {@code entityId}, and — crucially — only ever POSTs the Response to an ACS
 * URL it has on file for that SP (never to a URL taken from the request), which blocks open-redirect
 * style abuse.
 */
@Repository
public class ServiceProviderRegistry {

    private final Map<String, RegisteredServiceProvider> sps = new ConcurrentHashMap<>();

    public ServiceProviderRegistry() {
        RegisteredServiceProvider demoSp = new RegisteredServiceProvider(
                "http://localhost:8080/sp",
                "http://localhost:8080/sp/acs");
        sps.put(demoSp.entityId(), demoSp);
    }

    public Optional<RegisteredServiceProvider> findByEntityId(String entityId) {
        return Optional.ofNullable(sps.get(entityId));
    }
}
