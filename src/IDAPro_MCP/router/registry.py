"""
File-based instance registry for tracking active IDA Pro instances.

Each instance (GUI or headless) registers itself in a shared directory.
The registry allows the MCP server to discover and route to all instances.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any, Optional


def get_default_registry_path() -> str:
    """Get the default registry directory path.

    Uses the same directory as mrexodia's IDA Pro MCP plugin discovery
    mechanism for cross-compatibility: {APPDATA}/Hex-Rays/IDA Pro/mcp/instances/
    """
    if os.name == "nt":  # Windows
        base = os.environ.get("APPDATA", os.path.expanduser("~"))
        return os.path.join(base, "Hex-Rays", "IDA Pro", "mcp", "instances")
    else:
        base = os.path.expanduser("~")
        return os.path.join(base, ".idapro", "mcp", "instances")


class InstanceRegistry:
    """File-based registry for IDA Pro instances."""

    def __init__(self, registry_path: Optional[str] = None):
        self.registry_path = registry_path or get_default_registry_path()
        os.makedirs(self.registry_path, exist_ok=True)

    def _get_instance_path(self, instance_id: str) -> str:
        return os.path.join(self.registry_path, f"{instance_id}.json")

    def register(self, instance_id: str, metadata: dict) -> None:
        """Register or update an instance."""
        path = self._get_instance_path(instance_id)
        data = {
            "instance_id": instance_id,
            "metadata": metadata,
            "last_seen": time.time(),
            "registered_at": time.time(),
        }
        with open(path, "w") as f:
            json.dump(data, f)

    def unregister(self, instance_id: str) -> None:
        """Unregister an instance."""
        path = self._get_instance_path(instance_id)
        if os.path.isfile(path):
            os.remove(path)

    def get_instance(self, instance_id: str) -> Optional[dict]:
        """Get metadata for a specific instance."""
        path = self._get_instance_path(instance_id)
        if not os.path.isfile(path):
            return None
        try:
            with open(path) as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            return None

    def list_instances(self) -> dict[str, dict]:
        """List all registered instances.

        Supports two file formats:
        1. Our format: {instance_id}.json with {instance_id, metadata, last_seen, registered_at}
        2. mrexodia discovery format: instance_{port}.json with {host, port, pid, binary, backend}
        """
        instances: dict[str, dict] = {}
        if not os.path.isdir(self.registry_path):
            return instances

        for filename in os.listdir(self.registry_path):
            if not filename.endswith(".json"):
                continue

            filepath = os.path.join(self.registry_path, filename)
            try:
                with open(filepath) as f:
                    data = json.load(f)
            except (json.JSONDecodeError, IOError):
                continue

            # Detect format: mrexodia discovery format
            if "host" in data and "port" in data:
                instance_id = f"gui_{data['port']}"
                instances[instance_id] = {
                    "instance_id": instance_id,
                    "metadata": {
                        "host": data.get("host", "127.0.0.1"),
                        "port": data.get("port", 0),
                        "pid": data.get("pid"),
                        "binary_path": data.get("idb_path", ""),
                        "binary_name": data.get("binary", ""),
                        "type": data.get("backend", "gui"),
                    },
                    "last_seen": time.time(),
                    "registered_at": time.time(),
                }
            # Our format
            elif "instance_id" in data:
                instances[data["instance_id"]] = data

        return instances

    def get_active(self) -> Optional[str]:
        """Get the currently active instance ID (most recently seen)."""
        instances = self.list_instances()
        if not instances:
            return None
        return max(
            instances.keys(),
            key=lambda iid: instances[iid].get("last_seen", 0),
        )

    def set_active(self, instance_id: str) -> bool:
        """Set the active instance by updating its last_seen timestamp."""
        data = self.get_instance(instance_id)
        if not data:
            return False
        data["last_seen"] = time.time()
        path = self._get_instance_path(instance_id)
        with open(path, "w") as f:
            json.dump(data, f)
        return True

    def get_expired(self, instance_id: str) -> Optional[dict]:
        """Get metadata for an expired instance (for cleanup)."""
        return self.get_instance(instance_id)

    def cleanup_stale(self, max_age: float = 300.0) -> int:
        """Remove instances not seen for max_age seconds. Returns count removed."""
        now = time.time()
        removed = 0
        for instance_id in list(self.list_instances().keys()):
            data = self.get_instance(instance_id)
            if data and (now - data.get("last_seen", 0)) > max_age:
                self.unregister(instance_id)
                removed += 1
        return removed
