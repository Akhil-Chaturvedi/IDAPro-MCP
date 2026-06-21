"""
Tool router for multi-instance IDA Pro support.

Routes tool calls to the correct IDA instance (idalib subprocess or GUI plugin).
"""

from __future__ import annotations

from typing import Any, Optional

from ..idalib.session_manager import IdalibSessionManager
from .registry import InstanceRegistry


class ToolRouter:
    """Routes tool calls to the correct IDA instance."""

    def __init__(
        self,
        session_manager: IdalibSessionManager,
        registry: InstanceRegistry,
    ):
        self.session_manager = session_manager
        self.registry = registry
        self._default_instance_id: Optional[str] = None

    def set_default_instance(self, instance_id: str) -> None:
        """Set the default instance for tools that don't specify instance_id."""
        self._default_instance_id = instance_id

    def get_default_instance(self) -> Optional[str]:
        """Get the default instance ID."""
        if self._default_instance_id:
            return self._default_instance_id
        return self.registry.get_active()

    async def route_call(
        self,
        method: str,
        *params,
        instance_id: Optional[str] = None,
    ) -> Any:
        """Route a method call to the appropriate instance.

        Args:
            method: The method name to call on the instance
            *params: Parameters to pass to the method
            instance_id: Target instance ID (uses default if not specified)

        Returns:
            The result from the instance
        """
        target_id = instance_id or self.get_default_instance()
        if not target_id:
            raise ValueError(
                "No instance specified and no default instance available. "
                "Use open_binary() first to open a binary."
            )

        # Try idalib session first
        session = self.session_manager.get_session(target_id)
        if session:
            if not session.is_alive():
                raise ValueError(f"Instance {target_id} is not alive")
            return await session.call(method, *params)

        # Try registry (GUI plugin instances)
        instance_data = self.registry.get_instance(target_id)
        if instance_data:
            metadata = instance_data.get("metadata", {})
            host = metadata.get("host", "127.0.0.1")
            port = metadata.get("port")
            if port:
                from ..zeromcp import JsonRpcClient
                client = JsonRpcClient(host, port)
                return await client.call(method, *params)

        raise ValueError(f"Instance not found: {target_id}")

    def list_instances(self) -> list[dict]:
        """List all available instances (idalib + registry)."""
        instances = []

        # Add idalib sessions
        for info in self.session_manager.list_sessions():
            instances.append({
                "instance_id": info["instance_id"],
                "type": "idalib",
                "binary": info.get("binary_name", ""),
                "alive": info.get("alive", False),
            })

        # Add registry instances
        for iid, data in self.registry.list_instances().items():
            # Skip if already in idalib sessions
            if any(i["instance_id"] == iid for i in instances):
                continue
            metadata = data.get("metadata", {})
            instances.append({
                "instance_id": iid,
                "type": "gui_plugin",
                "binary": metadata.get("binary_name", ""),
                "alive": True,
            })

        return instances
