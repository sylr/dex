# Upgrading client authentication

## Client identifiers

Send the exact registered client ID, including case. A different spelling now fails even if the underlying database uses a case-insensitive collation.

## Token introspection

Clients calling `POST /token/introspect` must authenticate as a confidential client. Use HTTP Basic with the client ID and secret, send both fields in the form body, or use a configured federated client assertion as at the token endpoint. Use one authentication method per request. Anonymous callers and public clients receive HTTP 401.

A resource server can introspect access tokens that list its client ID in the audience. Configure a trusted peer and request the corresponding cross-client audience scope if the resource server and the requesting client have different IDs. Only the issuing client can introspect its own refresh tokens. Requests outside these boundaries return `{"active":false}`.

Update callers before upgrading Dex. Keep client secrets on a server you control.
