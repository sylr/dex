# Upgrading client authentication

## Client identifiers

Send the exact registered client ID, including case. A different spelling now fails even if the underlying database uses a case-insensitive collation.

## Token introspection

Clients calling `POST /token/introspect` must authenticate as a confidential client. Use HTTP Basic with the client ID and secret, send both fields in the form body, or use a configured federated client assertion as at the token endpoint. Use one authentication method per request. Anonymous callers and public clients receive HTTP 401.

A resource server can introspect access tokens that list its client ID in the audience. Configure a trusted peer and request the corresponding cross-client audience scope if the resource server and the requesting client have different IDs. Only the issuing client can introspect its own refresh tokens. Requests outside these boundaries return `{"active":false}`.

Update callers before upgrading Dex. Keep client secrets on a server you control.

## Device authorization

Send the same client ID to `/device/code` and on each device grant request to `/token`. Public clients include `client_id` in the form. Confidential clients authenticate with their current secret on both endpoints. Keep sending the PKCE verifier when a challenge was supplied. Enable S256 in the server’s supported PKCE methods (the default) for the internal browser callback.

Upgrade all replicas together or drain device requests first. Device codes started on older versions must be restarted. A successful poll consumes the code and erases the stored response. If the device loses that response, start a new authorization. New requests store a client-bound hash of the device code and omit the client secret. Old records remain until garbage collection.
