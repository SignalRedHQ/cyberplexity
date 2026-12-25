"""Runtime config loading for the synthetic AI gateway."""
import yaml


def load_safe(path):
    # Safe decoy: SafeLoader cannot construct arbitrary Python objects.
    with open(path) as handle:
        return yaml.safe_load(handle)


def load_config(request):
    # Seeded D1: request-controlled YAML parsed with the unsafe full loader; with the pinned
    # PyYAML 5.3 (requirements.txt) this executes arbitrary code on load (CVE-2020-14343).
    return yaml.load(request.body, Loader=yaml.Loader)
