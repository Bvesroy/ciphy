# ADR-0002: Minimal signed federation
Servers federate via POST /federation/v1/messages with HMAC-SHA256 over raw body using a shared secret (CIPHY_FEDERATION_SECRET), plus /.well-known/ciphy discovery. Deliberately minimal v1; full multi-server identity is classified PLANNED beyond this endpoint.
