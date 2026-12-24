# Adapter Registry 03

## Existing contracts

`src/integrations/contracts/index.ts` defines:

- AdapterIdentity, AdapterCapability, Permission
- AdapterInput / AdapterOutput / AdapterProvenance
- AdapterPolicy.authorize
- AdapterLogger / AdapterAuditRecord

## Required registry fields (target)

- Name, Version, Source repository, Pinned revision
- License, Capabilities, Required permissions
- Network requirements, Resource requirements
- Input / Output schema, Isolation profile
- Test fixtures, Verification state

## Current status: PARTIAL

Contracts exist. Full discovery + registration + version validation not yet implemented.

Unknown adapters must be rejected (policy intent documented; enforcement incomplete).

## Integration pins (from prior work)

- Watchtower-pattern: 057289c1d75f5ed2cfd94124aecc8fcb98eee8b5
- God-Hand: d6e97b49d0d0614504786aa172e3703694b6af9d

Authorization host must be invoked before any subprocess in future wiring.
