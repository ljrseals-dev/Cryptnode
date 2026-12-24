# Cryptnode Inference Portability 01

**Status:** Initial architecture and gateway implementation proposal  
**Target:** Portable inference; hardware details not yet specified  
**Base:** `main` at `463e5452bdc80ef6e7e0c7b2f32c3a004bd2b4e3`

## Decision

Cryptnode remains the evidence-first cybersecurity intelligence platform. It does not become a fork or replacement for vLLM. vLLM is one supported inference runtime behind a stable OpenAI-compatible API boundary. A portable gateway keeps model serving replaceable and prevents the TypeScript evidence/authorization core from acquiring Python/GPU dependencies.

## Architecture

```text
Cryptnode TypeScript core
  | evidence provenance / claims / decision gate / authorization
  v
Inference client boundary (future TypeScript adapter)
  v
Portable Python gateway (this milestone)
  | OpenAI-compatible /v1/models and /v1/chat/completions
  +--> vLLM server (preferred high-throughput backend where supported)
  +--> llama.cpp server (portable quantized-model backend)
  +--> Ollama or another compatible local server
  +--> remote HTTPS compatible endpoint (explicit opt-in)
```

The gateway only forwards inference requests. It does not run model tools, authorize security operations, mutate evidence, or convert model output into verified claims. All model output remains untrusted until evaluated against source evidence and the Cryptnode decision gate.

## Portability strategy

1. Keep the API contract independent from runtime-specific launch flags.
2. Detect host OS/architecture and the presence of selected runtime/driver commands without executing them.
3. Start with a loopback-only local endpoint; require an API key for non-loopback binding.
4. Permit remote upstreams only with explicit opt-in and HTTPS.
5. Keep model artifacts outside Git; record exact model ID/revision, license, source, format, SHA-256, quantization, and evaluation evidence in a future model manifest.
6. Select the runtime only after host inventory and an explicit deployment profile exist.

## vLLM reality check

Current vLLM documentation lists NVIDIA CUDA, AMD ROCm, Intel XPU, CPU variants, and Apple Silicon via the community-maintained vLLM-Metal plugin. Support is not one universal binary: operating system, architecture, Python, drivers, GPU generation, and plugin versions determine the install route. Standard vLLM documentation states Linux as the primary OS and no native Windows support; WSL with a compatible Linux distribution is the documented route. CPU support exists but has different performance and platform requirements. See:

- https://docs.vllm.ai/en/latest/getting_started/installation/
- https://docs.vllm.ai/en/latest/getting_started/installation/gpu/
- https://docs.vllm.ai/en/stable/getting_started/installation/cpu/

Therefore, portable means a portable Cryptnode interface with runtime-specific deployment profiles—not a promise that vLLM itself runs identically on every machine.

## Milestones

- CN-04: restore reproducible npm installation and document dependency provenance.
- CN-05: add the standard-library Python gateway and host capability inventory.
- CN-06: add TypeScript client contract, request/response validation, and integration tests.
- CN-07: add pinned deployment profiles for vLLM CUDA/ROCm/XPU/CPU and a portable llama.cpp-compatible backend.
- CN-08: add model manifest, license review, immutable revision/hash verification, and offline model inventory.
- CN-09: add evidence-grounded retrieval with source citations and conflict preservation.
- CN-10: integrate authorization policy into every adapter/tool execution path; add adversarial tests.
- CN-11: evaluate model outputs against a versioned cybersecurity benchmark; no production claims without measured results.

## Acceptance for this slice

- Lockfile uses HTTPS registry.npmjs.org tarballs with integrity hashes.
- Missing `@jridgewell/sourcemap-codec@1.6.0` lock entry is restored with registry metadata.
- Gateway defaults to loopback and rejects unsafe remote upstream configuration.
- Non-loopback bind requires gateway authentication.
- Request and response limits are enforced; upstream timeouts are bounded.
- No model weights, GPU dependencies, external actions, or automatic downloads are introduced.
- Node and Python CI both pass before merge.

## Not claimed

No full vLLM installation, GPU inference, local model execution, TypeScript-to-Python integration, RAG, streaming, OS isolation, or production readiness is claimed by this milestone.
