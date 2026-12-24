# Rollback Procedure

**Status:** TEMPLATE — no production migrations or deployments exist.

For every future migration record migration ID, reversibility, rollback command, data-loss risk, backup prerequisite, test dataset, and verification evidence.

Never run an untested migration against production data. Never drop or truncate user data as an implicit rollback. Test rollback against representative copied data. Irreversible migrations require explicit review and a forward-recovery plan. Feature flags must fail closed and must not silently enable external scanning.
