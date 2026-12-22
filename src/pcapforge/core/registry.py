"""Plugin registry for Root-me dissector modules."""

from __future__ import annotations

from pcapforge.core.contracts import DissectorModule


class ModuleRegistry:
    """Registry that stores and resolves dissector modules by slug."""

    def __init__(self) -> None:
        self._modules: dict[str, DissectorModule] = {}

    def register(self, module: DissectorModule) -> None:
        """Register a dissector module instance."""
        slug = module.metadata.slug
        if slug in self._modules:
            raise ValueError(f"Duplicate module slug: {slug}")
        self._modules[slug] = module

    def get(self, slug: str) -> DissectorModule:
        """Retrieve a module by slug or raise KeyError."""
        if slug not in self._modules:
            available = ", ".join(sorted(self._modules)) or "<none>"
            raise KeyError(f"Unknown module '{slug}'. Available: {available}")
        return self._modules[slug]

    def list_modules(self) -> list[DissectorModule]:
        """Return all registered modules sorted by slug."""
        return [self._modules[k] for k in sorted(self._modules)]


def build_default_registry() -> ModuleRegistry:
    """Build the default registry with all built-in Root-me modules."""
    from pcapforge.modules.telnet_creds import TelnetCredsModule

    registry = ModuleRegistry()
    registry.register(TelnetCredsModule())
    return registry
