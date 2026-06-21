"""
Core API module — database and server operations.

Provides tools for:
- IDB metadata, save, open, close, list
- Server health, warmup
- Multi-instance management
"""

from __future__ import annotations

import os
import time
from typing import Annotated, Any, Optional

from .framework import tool, unsafe, tool_timeout
from .idalib.session_manager import IdalibSessionManager
from .router.registry import InstanceRegistry
from .router.router import ToolRouter
from .sync import idasync

# Global state
_session_manager: Optional[IdalibSessionManager] = None
_registry: Optional[InstanceRegistry] = None
_router: Optional[ToolRouter] = None


def set_session_manager(manager: IdalibSessionManager) -> None:
    """Inject the session manager (called by server.py on startup)."""
    global _session_manager
    _session_manager = manager


def set_registry(registry: InstanceRegistry) -> None:
    """Inject the instance registry."""
    global _registry
    _registry = registry


def set_router(router: ToolRouter) -> None:
    """Inject the tool router."""
    global _router
    _router = router


def get_router() -> ToolRouter:
    """Get the tool router instance."""
    if _router is None:
        raise RuntimeError("Router not initialized")
    return _router


# ===========================================================================
# Core Tools
# ===========================================================================


@tool
@idasync
def server_health() -> dict:
    """Health/ready probe for MCP server and current IDB state.

    Returns server status, session count, and basic health indicators.
    """
    sessions = _session_manager.list_sessions() if _session_manager else []
    registry_instances = _registry.list_instances() if _registry else {}

    return {
        "ok": True,
        "server": "IDAPro-MCP",
        "version": "0.1.0",
        "sessions": {
            "idalib": len(sessions),
            "registry": len(registry_instances),
            "total": len(sessions) + len(registry_instances),
        },
        "sessions_detail": sessions,
        "timestamp": time.time(),
    }


@tool
@idasync
async def server_warmup(
    wait_auto_analysis: Annotated[bool, "Wait for auto analysis queue"] = True,
    wait_db_ready: Annotated[bool, "Wait for database to finish loading (background loading)"] = True,
) -> dict:
    """Warm up server caches and optionally wait for auto-analysis.

    Call this after opening a binary to ensure analysis is complete
    before querying functions, strings, etc.
    """
    steps = []
    ok = True

    # Check sessions
    if _session_manager:
        sessions = _session_manager.list_sessions()
        steps.append({
            "step": "check_sessions",
            "ok": True,
            "detail": f"{len(sessions)} session(s) active",
        })

        for info in sessions:
            instance_id = info["instance_id"]

            # Wait for database to finish loading (background thread)
            if wait_db_ready:
                try:
                    router = get_router()
                    import asyncio
                    for _ in range(120):  # poll up to 120s
                        meta = await router.route_call("get_metadata", instance_id=instance_id)
                        if isinstance(meta, dict) and meta.get("status") != "loading":
                            break
                        await asyncio.sleep(1)
                    steps.append({
                        "step": f"wait_db_ready_{instance_id}",
                        "ok": True,
                    })
                except Exception as e:
                    steps.append({
                        "step": f"wait_db_ready_{instance_id}",
                        "ok": False,
                        "error": str(e),
                    })
                    ok = False

            # Wait for auto-analysis on each session
            if wait_auto_analysis:
                try:
                    router = get_router()
                    await router.route_call("wait_auto_analysis", instance_id=instance_id)
                    steps.append({
                        "step": f"wait_auto_analysis_{instance_id}",
                        "ok": True,
                    })
                except Exception as e:
                    steps.append({
                        "step": f"wait_auto_analysis_{instance_id}",
                        "ok": False,
                        "error": str(e),
                    })
                    ok = False
    else:
        steps.append({
            "step": "check_sessions",
            "ok": False,
            "error": "Session manager not initialized",
        })
        ok = False

    health_result = await server_health()
    return {
        "ok": ok,
        "steps": steps,
        "health": health_result,
    }


@tool
@idasync
async def idb_meta() -> dict:
    """Get IDB metadata for the current/default instance.

    Returns file path, architecture, bitness, function count, etc.
    """
    router = get_router()
    try:
        return await router.route_call("get_metadata")
    except ValueError as e:
        return {"error": f"No instance available. Use idb_open() first to open a binary. ({e})"}


@tool
@idasync
async def idb_save(
    path: Annotated[str, "Optional destination path (default: current IDB path)"] = "",
) -> dict:
    """Save active IDB to disk, optionally to a provided path."""
    router = get_router()
    return await router.route_call("idb_save", path)


@tool
@tool_timeout(600.0)
async def idb_open(
    input_path: Annotated[str, "Path to the binary file to analyze"],
    run_auto_analysis: Annotated[bool, "Run automatic analysis on the binary"] = True,
    build_caches: Annotated[bool, "Build core caches after open"] = True,
    init_hexrays: Annotated[bool, "Initialize Hex-Rays decompiler after open"] = True,
    idle_ttl_sec: Annotated[
        int,
        "Idle time-to-live in seconds before auto-termination (default: 300, 0 = no timeout)",
    ] = 300,
) -> dict:
    """Open a binary in a new headless idalib session.

    This spawns an isolated IDA Pro subprocess that analyzes the binary
    without any GUI. Returns an instance_id for subsequent tool calls.

    Use this as your FIRST tool when starting analysis of a new binary.
    """
    if not os.path.isfile(input_path):
        return {"error": f"Binary not found: {input_path}"}

    if _session_manager is None:
        return {"error": "Session manager not initialized"}

    result = await _session_manager.open_session(
        binary_path=input_path,
        run_auto_analysis=run_auto_analysis,
        build_caches=build_caches,
        init_hexrays=init_hexrays,
        idle_ttl_sec=idle_ttl_sec,
    )

    if "error" in result:
        return result

    # Register with router
    if _router:
        _router.set_default_instance(result["instance_id"])

    # Register with file registry
    if _registry:
        _registry.register(result["instance_id"], {
            "binary_path": input_path,
            "binary_name": os.path.basename(input_path),
            "type": "idalib",
        })

    return result


@tool
def idb_list() -> list[dict]:
    """List all open IDA sessions (idalib + GUI plugin instances)."""
    if _router:
        result = _router.list_instances()
        if result is None:
            return []
        return result
    if _session_manager:
        result = _session_manager.list_sessions()
        if result is None:
            return []
        return result
    return []


@tool
async def idb_close(
    instance_id: Annotated[str, "Instance ID to close (default: current active)"] = "",
) -> dict:
    """Close an IDA session and its database.

    If no instance_id is provided, closes the current active session.
    """
    target_id = instance_id
    if not target_id and _router:
        target_id = _router.get_default_instance() or ""

    if not target_id:
        return {"error": "No instance specified and no active instance"}

    if _session_manager:
        closed = await _session_manager.close_session(target_id)
        if closed:
            if _registry:
                _registry.unregister(target_id)
            return {"ok": True, "instance_id": target_id}

    return {"error": f"Instance not found: {target_id}"}


# ===========================================================================
# Multi-Instance Management Tools
# ===========================================================================


@tool
def list_instances() -> list[dict]:
    """List all registered IDA Pro instances with their metadata.

    Returns both headless (idalib) and GUI plugin instances.
    """
    if _router:
        return _router.list_instances()
    return []


@tool
def get_instance_info(
    instance_id: Annotated[str, "Instance ID to get info for"] = "",
) -> dict:
    """Get metadata for a specific instance."""
    target_id = instance_id
    if not target_id and _router:
        target_id = _router.get_default_instance() or ""

    if not target_id:
        return {"error": "No instance specified"}

    if _session_manager:
        session = _session_manager.get_session(target_id)
        if session:
            return session.get_info()

    if _registry:
        data = _registry.get_instance(target_id)
        if data:
            return data

    return {"error": f"Instance not found: {target_id}"}


@tool
def set_active_instance(
    instance_id: Annotated[str, "Instance ID to set as active"],
) -> dict:
    """Set the active instance for subsequent tool calls."""
    if _router:
        _router.set_default_instance(instance_id)
    if _registry:
        _registry.set_active(instance_id)
    return {"ok": True, "instance_id": instance_id}


@tool
async def close_instance(
    instance_id: Annotated[str, "Instance ID to close"],
) -> dict:
    """Close a specific instance and its database."""
    return await idb_close(instance_id=instance_id)
