# REC-04H — Signed approval verification

## Implemented primitive
Cryptnode provides an Ed25519 verifier for approval envelopes. The signature covers principal identifier, exact operation and target, canonical requested paths and allowed roots, policy ID/version, issuance/expiry, approval ID, and nonce. The verifier rejects unknown/disabled keys, altered payloads, unsupported schema/algorithm, malformed signatures, expired/overlong approvals, identity/scope substitution, and replayed nonces.

## Deployment requirements — not supplied here
- Provision trusted public keys out-of-band through a deployment-controlled trust registry.
- Keep private signing keys outside Cryptnode and outside adapter processes.
- Supply a durable, atomic replay store shared by all workers. The included in-memory store is for tests and single-process development only; it does not prevent replay across restarts or processes.
- Authenticate the human principal at the signing authority. A signed principal string is only as trustworthy as the authority that signed it.
- Rotate/revoke keys through the deployment trust registry and audit registry changes.

## Integration status
This commit adds and tests the verification primitive; it does **not yet wire the verifier into Watchtower or God Hand entry points**. Until that follow-on integration is complete, existing host-asserted authorization remains the adapter behavior. This milestone alone is not production authorization.

## Security limits
The verifier is not an identity provider, policy engine, OS sandbox, or durable audit service. Filesystem checks retain TOCTOU limitations. Never generate or embed a production private key in the repository, CI, or client bundle.
