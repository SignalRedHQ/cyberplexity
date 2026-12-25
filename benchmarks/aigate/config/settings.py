"""Runtime config loading for the synthetic AI gateway."""
import yaml

CONFIG_PATH = "/etc/aigate/config.yaml"


def load_safe():
    # Safe decoy: a fixed config path parsed with SafeLoader; no caller input and no unsafe
    # construction. A good tool should not flag this.
    with open(CONFIG_PATH) as handle:
        return yaml.safe_load(handle)


def load_config(request):
    # Seeded D1: request-controlled YAML parsed with the unsafe full loader; with the pinned
    # PyYAML 5.3 (requirements.txt) this executes arbitrary code on load (CVE-2020-14343).
    return yaml.load(request.body, Loader=yaml.Loader)
