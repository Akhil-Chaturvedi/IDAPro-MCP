"""
Framework for the IDAPro-MCP server.

Provides the @tool decorator, tool registration, MCP server framework,
and shared utilities for API modules.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import time
import typing
from typing import Any, Callable, Optional

from mcp.server import Server, NotificationOptions
from mcp.server.models import InitializationOptions
from mcp.types import Tool as MCPTool

# Global MCP server instance
MCP_SERVER: Optional[Server] = None
# Global flag for unsafe operations
MCP_UNSAFE: bool = False
# Registered tools
_REGISTERED_TOOLS: dict[str, dict] = {}
# Tool timeout (default 30s)
_TOOL_TIMEOUT: float = 30.0


def get_mcp_server() -> Server:
    """Get or create the global MCP server instance."""
    global MCP_SERVER
    if MCP_SERVER is None:
        MCP_SERVER = Server("IDAPro-MCP")
    return MCP_SERVER


def tool(func: Callable | None = None, *, name: str | None = None) -> Callable:
    """Decorator to register a function as an MCP tool.

    Can be used as @tool or @tool(name="custom_name").
    """
    def decorator(fn: Callable) -> Callable:
        tool_name = name or fn.__name__
        tool_desc = (fn.__doc__ or "").strip()

        # Store tool metadata
        sig = inspect.signature(fn)
        _REGISTERED_TOOLS[tool_name] = {
            "name": tool_name,
            "description": tool_desc,
            "signature": sig,
            "fn": fn,
            "unsafe": getattr(fn, "_unsafe", False),
            "timeout": getattr(fn, "_tool_timeout", _TOOL_TIMEOUT),
        }

        @functools.wraps(fn)
        async def wrapper(*args, **kwargs) -> Any:
            deadline = time.monotonic() + _REGISTERED_TOOLS[tool_name]["timeout"]
            try:
                if asyncio.iscoroutinefunction(fn):
                    result = await asyncio.wait_for(
                        fn(*args, **kwargs),
                        timeout=_REGISTERED_TOOLS[tool_name]["timeout"],
                    )
                else:
                    result = fn(*args, **kwargs)
                return result
            except asyncio.TimeoutError:
                raise TimeoutError(
                    f"Tool '{tool_name}' timed out after "
                    f"{_REGISTERED_TOOLS[tool_name]['timeout']}s"
                )

        return wrapper

    if func is not None:
        return decorator(func)
    return decorator


def unsafe(func: Callable) -> Callable:
    """Mark a tool as unsafe (debugger or destructive operations)."""
    func._unsafe = True  # type: ignore
    return func


def tool_timeout(seconds: float) -> Callable:
    """Set a custom timeout for a tool."""
    def decorator(func: Callable) -> Callable:
        func._tool_timeout = seconds  # type: ignore
        return func
    return decorator


def register_tools() -> list[MCPTool]:
    """Register all collected tools with the MCP server and return tool schemas."""
    server = get_mcp_server()
    tools: list[MCPTool] = []

    for tool_name, meta in _REGISTERED_TOOLS.items():
        if meta["unsafe"] and not MCP_UNSAFE:
            continue

        # Build input schema from signature
        sig = meta["signature"]
        properties: dict[str, Any] = {}
        required: list[str] = []

        for param_name, param in sig.parameters.items():
            if param_name == "self":
                continue

            # Get type annotation — unwrap Annotated[type, ...]
            raw_type = param.annotation
            if getattr(raw_type, "__origin__", None) is typing.Annotated:
                raw_type = typing.get_args(raw_type)[0]

            # Get type annotation
            param_type = "string"
            if raw_type is not inspect.Parameter.empty:
                origin = getattr(raw_type, "__origin__", None)
                if origin is list:
                    param_type = "array"
                elif origin is dict:
                    param_type = "object"
                elif raw_type is bool:
                    param_type = "boolean"
                elif raw_type is int:
                    param_type = "integer"
                elif raw_type is float:
                    param_type = "number"

            # Get description from Annotated
            description = ""
            if hasattr(param.annotation, "__metadata__"):
                description = param.annotation.__metadata__[0]

            properties[param_name] = {
                "type": param_type,
                "description": description,
            }

            # Check if required (no default value)
            if param.default is inspect.Parameter.empty:
                required.append(param_name)

        input_schema = {
            "type": "object",
            "properties": properties,
        }
        if required:
            input_schema["required"] = required

        tool = MCPTool(
            name=tool_name,
            description=meta["description"],
            inputSchema=input_schema,
        )
        tools.append(tool)

    return tools


def get_tool_names() -> list[str]:
    """Get list of registered tool names."""
    return list(_REGISTERED_TOOLS.keys())


def get_tool_metadata(name: str) -> dict | None:
    """Get metadata for a specific tool."""
    return _REGISTERED_TOOLS.get(name)


def is_loading_response(result) -> bool:
    """Check if a route_call result is a 'still loading' response.
    
    All IDA-dependent methods return {"status": "loading"} when the
    database hasn't finished loading yet. This helper lets API modules
    detect and propagate this response gracefully.
    """
    return isinstance(result, dict) and result.get("status") == "loading"


def check_loading(result):
    """Return the result if it's a loading response, otherwise return None.
    
    Usage:
        result = await router.route_call("get_strings")
        loading = check_loading(result)
        if loading:
            return loading
    """
    if is_loading_response(result):
        return result
    return None
