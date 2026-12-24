# Cryptnode Portable Inference Gateway

This first inference slice adds a dependency-free Python gateway between Cryptnode and an OpenAI-compatible inference server. It is designed to keep Cryptnode independent of a specific GPU vendor, model family, or inference runtime.

## Scope in this milestone

- Forward `GET /v1/models` and `POST /v1/chat/completions` to a configured upstream.
- Default to a loopback vLLM endpoint at `http://127.0.0.1:8000/v1`.
- Allow other OpenAI-compatible servers (for example, llama.cpp server or Ollama-compatible endpoints) by configuration, without embedding runtime-specific code.
- Provide `/healthz` and a non-invasive `/host-capabilities` inventory.
- Enforce request/response size limits, upstream timeouts, optional gateway authentication, and conservative remote-upstream rules.
- Use only the Python standard library; no model weights or GPU packages are installed by this service.

## Run

From the repository root:

```sh
PYTHONPATH=services/inference python -m cryptnode_inference
```

Environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `CRYPTNODE_BIND_HOST` | `127.0.0.1` | Gateway bind address; non-loopback requires an API key |
| `CRYPTNODE_PORT` | `8090` | Gateway port |
| `CRYPTNODE_LLM_BASE_URL` | `http://127.0.0.1:8000/v1` | OpenAI-compatible upstream base URL |
| `CRYPTNODE_LLM_API_KEY` | unset | Optional upstream bearer token |
| `CRYPTNODE_API_KEY` | unset | Required if binding beyond loopback; protects gateway routes |
| `CRYPTNODE_LLM_ALLOW_REMOTE` | `false` | Explicit opt-in for remote HTTPS upstreams |
| `CRYPTNODE_LLM_TIMEOUT_SECONDS` | `60` | Upstream timeout |
| `CRYPTNODE_MAX_REQUEST_BYTES` | `1048576` | Maximum inbound JSON body |
| `CRYPTNODE_MAX_RESPONSE_BYTES` | `8388608` | Maximum upstream response |

The remote-upstream opt-in is not a general network policy. Deployments must still enforce egress restrictions at the host/container/network layer. Never put secrets in URLs.

## API surface

- `GET /healthz` — process health only; it does not claim the upstream model is ready.
- `GET /host-capabilities` — reports OS/architecture and whether selected runtime/GPU utility commands are present. It does not execute them or prove hardware readiness.
- `GET /v1/models` — proxied upstream model listing.
- `POST /v1/chat/completions` — proxied non-streaming chat completion.

Streaming is deliberately rejected with HTTP 501 in this version. Tool calls are passed through as model response data only; this gateway does not execute tools. Model output is untrusted and is not a Cryptnode evidence record.

## Tests

```sh
PYTHONPATH=services/inference python -m unittest discover -s services/inference/tests -v
```

## Runtime compatibility boundary

The gateway speaks an OpenAI-compatible HTTP API. Runtime installation remains a separate, hardware-specific operation. vLLM supports multiple platform backends, but the exact install path depends on OS, architecture, driver/runtime versions, and device. Apple Silicon GPU acceleration uses the community-maintained vLLM-Metal plugin; do not assume the standard Linux CUDA wheel is portable. See the [vLLM installation matrix](https://docs.vllm.ai/en/latest/getting_started/installation/) and [GPU installation guide](https://docs.vllm.ai/en/latest/getting_started/installation/gpu/).

No model is bundled, downloaded, or selected by this gateway. Model revision pinning, artifact hashes, licensing review, prompt/evidence separation, and evaluation gates are required before a model is admitted to the Cryptnode registry.

## Explicit limitations

This is an integration scaffold, not a complete LLM product or production deployment. It has no model registry, retrieval/RAG layer, streaming transport, model download manager, inference runtime installer, persistent conversation store, or autonomous agent/tool execution. It is not an OS sandbox. Keep it bound to loopback until deployment authentication, TLS termination, and network policy are reviewed.
