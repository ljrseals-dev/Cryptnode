# God Hand — Cryptnode Integration

**Repository:** [ljrseals-dev/God-Hand](https://github.com/ljrseals-dev/God-Hand)  
**Pinned source:** `d6e97b49d0d0614504786aa172e3703694b6af9d`  
**License:** MIT; retain copyright and license notice  
**Package:** Python `godhand` 1.0.0, Python `>=3.10`, PyYAML runtime dependency  
**Cryptnode adapter:** `src/integrations/god-hand`  
**Integration mode:** replay-only, monitor-only, advisory evidence

## Purpose

God Hand is a host-side defensive architecture for observing nested-virtualization/KVM telemetry, scoring anomalies, applying policy, and recording a hash-chained forensic trail. Cryptnode installs it as a separately pinned Python component and invokes only its offline replay path.

## Safety boundary

Cryptnode's adapter hard-codes `--source replay` and `--mode monitor`. It does not expose the live eBPF source, `contain` or `enforce` modes, or any actuator selection. It uses `shell: false`, a bounded timeout/output size, temporary HOME/TMP, explicit allowed roots, regular-file checks, and a clean pinned checkout check.

The adapter verifies the resulting God Hand forensic chain and hashes the resulting JSONL file. This hash identifies bytes; it does not authenticate the producer or prove the truth of an event.

**No live host control is installed or enabled.** No guest is throttled, frozen, revoked, or terminated by Cryptnode. The upstream project's reference eBPF path is not loaded. The GitHub Actions fixture replays one synthetic event only.

## Install / provision

The integration workflow provisions God Hand from the exact commit into a disposable Python virtual environment. Production deployment should do the same in a separately managed, unprivileged worker:

```sh
git clone --no-checkout https://github.com/ljrseals-dev/God-Hand.git god-hand
git -C god-hand checkout --detach d6e97b49d0d0614504786aa172e3703694b6af9d
python3 -m venv .venv
. .venv/bin/activate
pip install --no-deps ./god-hand
pip install 'PyYAML>=6.0'
```

Do not install the optional BCC/eBPF extra for Cryptnode's replay-only integration. Keep the Python environment isolated from Cryptnode's Node.js runtime.

## Usage

```ts
import { runGodHandReplay } from "@ljrseals-dev/cryptnode/god-hand";

const result = await runGodHandReplay({
  checkoutPath: "/opt/cryptnode/god-hand",
  configRoot: "/opt/cryptnode/god-hand/configs",
  replayFile: "/srv/approved-lab/events.jsonl",
  forensicsPath: "/srv/approved-lab/forensics.jsonl",
  allowedRoots: ["/opt/cryptnode/god-hand", "/srv/approved-lab"]
});
```

A completed result requires a valid forensic hash chain. Process failure, timeout, output cap, invalid chain, or source pin mismatch remains an error/unknown result, never CLEAN.

## Upstream limitations retained

- God Hand's BCC/eBPF source is explicitly a reference; tracepoint names and fields require validation on the target kernel.
- Thresholds and weights are illustrative and require environment-specific evaluation.
- The forensic hash chain is not a digital signature and does not prevent a sufficiently privileged writer from rewriting the whole chain.
- The upstream README reports 15 tests; this integration workflow does not substitute for a full independent security review.
- The adapter is not an OS sandbox. Use unprivileged isolated workers, read-only source/config mounts, output quotas, network denial, and resource limits.

## Rollback

Stop invoking the adapter and remove the separately provisioned God Hand checkout/virtual environment. Cryptnode core does not depend on God Hand. Preserve any forensic output according to the evidence-retention policy.

## Status

The integration is limited to the replay/monitor boundary. Live KVM/eBPF telemetry, policy enforcement, real containment backends, and production deployment are out of scope and NOT ENABLED.
