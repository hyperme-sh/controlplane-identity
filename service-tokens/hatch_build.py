"""Build the service-only distribution from the same source as Identity."""
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class ServiceTokensHook(BuildHookInterface):
    def initialize(self, version, build_data):
        root = Path(self.root)
        # An extracted sdist already contains the standalone module and notices.
        module = "controlplane_service_tokens.py"
        if (root / module).is_file():
            return
        source = root.parent / "src/controlplane_identity/security/service_tokens.py"
        build_data["force_include"][str(source)] = module
        for name in ("LICENSE", "NOTICE"):
            build_data["force_include"][str(root.parent / name)] = name
