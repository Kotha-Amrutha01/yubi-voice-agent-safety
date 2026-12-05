"""Configurable policy management: loading, validation, enabling/disabling, and versioning."""

from hashlib import sha256
import json
from pathlib import Path
from typing import Iterable

import yaml
from pydantic import ValidationError

from src.core.constants import POLICY_ENGINE_VERSION
from src.core.exceptions import PolicyError
from src.core.models import PolicyDefinition


class PolicyManager:
    """Manages configurable safety policies loaded from JSON/YAML or database records."""

    def __init__(self, policies: Iterable[PolicyDefinition] | None = None) -> None:
        self._policies: dict[str, PolicyDefinition] = {}
        if policies:
            for policy in policies:
                self.upsert_policy(policy)

    @classmethod
    def from_file(cls, file_path: str | Path) -> "PolicyManager":
        """Load and validate policies from a JSON or YAML configuration file."""
        path = Path(file_path)
        if not path.exists():
            raise PolicyError(f"Policy configuration file not found: {path}")

        raw_text = path.read_text(encoding="utf-8")
        try:
            if path.suffix.lower() in {".yaml", ".yml"}:
                data = yaml.safe_load(raw_text)
            else:
                data = json.loads(raw_text)
        except Exception as exc:
            raise PolicyError(f"Failed to parse policy file '{path}': {exc}") from exc

        raw_policies = data.get("policies", data) if isinstance(data, dict) else data
        if not isinstance(raw_policies, list):
            raise PolicyError("Policy file must contain a list of policies or {'policies': [...]}.")

        manager = cls()
        for item in raw_policies:
            try:
                policy = PolicyDefinition.model_validate(item)
            except ValidationError as exc:
                raise PolicyError(f"Invalid policy definition: {exc}") from exc
            manager.upsert_policy(policy)
        return manager

    def upsert_policy(self, policy: PolicyDefinition) -> PolicyDefinition:
        """Register or update a policy definition."""
        self._policies[policy.policy_id] = policy
        return policy

    def get_policy(self, policy_id: str) -> PolicyDefinition:
        """Retrieve a policy by ID or raise PolicyError."""
        if policy_id not in self._policies:
            raise PolicyError(f"Policy '{policy_id}' does not exist.")
        return self._policies[policy_id]

    def list_policies(self, enabled_only: bool = False) -> list[PolicyDefinition]:
        """Return all policies or only enabled policies."""
        policies = list(self._policies.values())
        if enabled_only:
            return [p for p in policies if p.enabled_status]
        return policies

    def set_enabled(self, policy_id: str, enabled: bool) -> PolicyDefinition:
        """Enable or disable a policy and bump patch version for audit traceability."""
        policy = self.get_policy(policy_id)
        if policy.enabled_status == enabled:
            return policy
        updated = policy.model_copy(
            update={
                "enabled_status": enabled,
                "policy_version": self._bump_patch_version(policy.policy_version),
            }
        )
        self._policies[policy_id] = updated
        return updated

    def update_policy(self, policy_id: str, updates: dict) -> PolicyDefinition:
        """Update configurable fields of a policy and increment its version."""
        policy = self.get_policy(policy_id)
        merged = policy.model_dump()
        merged.update({k: v for k, v in updates.items() if v is not None})
        merged["policy_id"] = policy_id
        merged["policy_version"] = self._bump_patch_version(policy.policy_version)
        try:
            updated = PolicyDefinition.model_validate(merged)
        except ValidationError as exc:
            raise PolicyError(f"Invalid policy update for '{policy_id}': {exc}") from exc
        self._policies[policy_id] = updated
        return updated

    def get_snapshot_version(self) -> str:
        """Compute a deterministic policy snapshot identifier from enabled policy IDs and versions."""
        enabled = sorted(
            (p.policy_id, p.policy_version) for p in self.list_policies(enabled_only=True)
        )
        digest = sha256(json.dumps(enabled).encode("utf-8")).hexdigest()[:8]
        return f"{POLICY_ENGINE_VERSION}+{digest}"

    @staticmethod
    def _bump_patch_version(version: str) -> str:
        parts = version.split(".")
        if len(parts) == 3 and all(p.isdigit() for p in parts):
            return f"{parts[0]}.{parts[1]}.{int(parts[2]) + 1}"
        return f"{version}.1"
