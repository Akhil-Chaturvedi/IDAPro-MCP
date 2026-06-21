"""
Instance router for multi-instance IDA Pro support.

Routes tool calls to the correct IDA instance based on instance_id.
"""

from __future__ import annotations

from .registry import InstanceRegistry
from .router import ToolRouter

__all__ = ["InstanceRegistry", "ToolRouter"]
