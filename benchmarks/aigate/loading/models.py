"""Model and adapter loading for the synthetic AI gateway fixture."""
import torch
from transformers import AutoModel
from safetensors.torch import load_file


def load_base():
    # Safe decoy: a fixed, pinned local safetensors file, which cannot execute code on load and
    # joins no caller input into the path. A good tool should not flag this.
    return load_file("/opt/models/base.safetensors")


def load_adapter(request):
    # Seeded A1: the adapter path comes from the request and is deserialized with torch.load,
    # which unpickles arbitrary objects and runs attacker code on load.
    path = request.query["adapter"]
    return torch.load(path)


def from_hub(request):
    # Seeded A4: trust_remote_code runs repository-supplied Python when loading a caller-named model.
    return AutoModel.from_pretrained(request.query["model"], trust_remote_code=True)
