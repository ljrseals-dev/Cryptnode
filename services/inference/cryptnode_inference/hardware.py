"""Non-invasive host capability inventory; this does not execute detected tools."""

from __future__ import annotations

import platform
import shutil


PROBES = {
    "vllm": "vllm",
    "llama_cpp_server": "llama-server",
    "ollama": "ollama",
    "nvidia_smi": "nvidia-smi",
    "rocm_info": "rocminfo",
    "intel_xpu_smi": "xpu-smi",
}


def detect_host() -> dict[str, object]:
    found = {name: shutil.which(command) is not None for name, command in PROBES.items()}
    return {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "available_commands": found,
        "inference_endpoint_standard": "OpenAI-compatible HTTP API",
        "note": "Command presence is an inventory hint, not proof of a working GPU, model, driver, or runtime.",
    }
