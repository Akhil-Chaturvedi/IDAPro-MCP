"""
MCP Server entry point for IDAPro-MCP.

Sets up the MCP server, registers all tools, and handles
the MCP protocol lifecycle.
"""

from __future__ import annotations

import asyncio
import inspect
import sys
import typing
from typing import Any

from mcp.server.models import InitializationOptions
from mcp.types import Tool as MCPTool

from . import api_core
from . import api_query
from . import api_memory
from . import api_instructions
from . import api_search
from . import api_import_export
from . import api_segments
from . import api_xrefs
from . import api_strings
from . import api_analysis
from . import api_heads
from . import api_names
from . import api_hexrays
from . import api_types
from . import api_modify
from . import api_comments
from . import api_stack
from . import api_patch
from . import api_sigmaker
from . import api_python
from . import api_debug
from . import api_info
from . import api_entries
from . import api_hooks
from . import api_flow
from . import api_resources
from .api_resources import (
    resolve_resource,
    RESOURCE_URIS,
    RESOURCE_DESCRIPTIONS,
)
from .tool_registry import (
    DynamicToolRegistry,
    TOOL_CATEGORIES,
    ALIASED_TOOLS,
    get_registry,
)
from .framework import (
    MCP_SERVER,
    MCP_UNSAFE,
    get_mcp_server,
    register_tools,
    tool,
)
from .idalib.session_manager import IdalibSessionManager
from .idalib.supervisor import IdalibSupervisor
from .router.registry import InstanceRegistry
from .router.router import ToolRouter
from .sync import idasync


class IDAProMCPServer:
    """Main MCP server for IDA Pro."""

    def __init__(self, unsafe: bool = False, tool_mode: str = "dynamic"):
        """Initialize the MCP server.

        Args:
            unsafe: Enable unsafe (debugger) tools
            tool_mode: Tool exposure mode:
                - 'dynamic': Only expose discover_tools + load_toolset initially
                - 'aliased': Expose only 5 aliased meta-tools + discover_categories
                - 'full': Expose all 245 tools at once
        """
        global MCP_UNSAFE
        MCP_UNSAFE = unsafe

        # Initialize components
        self.session_manager = IdalibSessionManager()
        self.registry = InstanceRegistry()
        self.router = ToolRouter(self.session_manager, self.registry)
        self.supervisor = IdalibSupervisor(self.session_manager)

        # Initialize dynamic tool registry
        self.tool_registry = get_registry()
        self.tool_registry.set_mode(tool_mode)
        self._loaded_category: str | None = None

        # Inject into API modules
        api_core.set_session_manager(self.session_manager)
        api_core.set_registry(self.registry)
        api_core.set_router(self.router)

        # Get MCP server
        self.server = get_mcp_server()

        # Register handlers
        self._register_handlers()

    def _register_handlers(self) -> None:
        """Register MCP protocol handlers with dynamic tool support."""

        @self.server.list_tools()
        async def handle_list_tools() -> list[MCPTool]:
            # Get visible tools based on current mode
            visible = self.tool_registry.get_visible_tools()

            # If we've loaded a category, add those tools too
            if self._loaded_category:
                category_tools = self.tool_registry.get_category_tools(self._loaded_category)
                visible.extend(category_tools)

            # Convert to MCPTool format
            tools = []
            for t in visible:
                tool = MCPTool(
                    name=t["name"],
                    description=t.get("description", ""),
                    inputSchema=t.get("inputSchema", {"type": "object", "properties": {}}),
                )
                tools.append(tool)
            return tools

        @self.server.call_tool()
        async def handle_call_tool(
            name: str,
            arguments: dict | None,
        ) -> list[dict]:
            from .framework import _REGISTERED_TOOLS

            args = arguments or {}

            # Handle discovery/management tools
            if name == "discover_categories":
                categories = []
                for cat_id, cat_info in TOOL_CATEGORIES.items():
                    categories.append({
                        "id": cat_id,
                        "name": cat_id.replace("_", " ").title(),
                        "description": cat_info["description"],
                        "tool_count": len(cat_info["tools"]),
                    })
                return [{"type": "text", "text": str(categories)}]

            if name == "load_toolset":
                category = args.get("category", "")
                if category not in TOOL_CATEGORIES:
                    return [{"type": "text", "text": f"Unknown category: {category}"}]
                self._loaded_category = category
                cat_info = TOOL_CATEGORIES[category]
                return [{
                    "type": "text",
                    "text": f"Loaded {len(cat_info['tools'])} tools from '{category}': {', '.join(cat_info['tools'])}",
                }]

            if name == "open_target":
                # Delegate to idb_open — map 'path' param to 'input_path'
                from .api_core import idb_open
                mapped_args = dict(args)
                if "path" in mapped_args:
                    mapped_args["input_path"] = mapped_args.pop("path")
                result = await idb_open(**mapped_args)
                # Set session context — this makes common tools available
                if "instance_id" in result:
                    self.tool_registry.set_session_context("binary_loaded")
                import json
                return [{"type": "text", "text": json.dumps(result, indent=2)}]

            if name == "close_target":
                # Close the current session and reset context
                self.tool_registry.set_session_context("")
                self._loaded_category = None
                return [{"type": "text", "text": "Target closed. Returning to discovery mode."}]

            if name == "list_resources":
                from .api_resources import RESOURCE_URIS, RESOURCE_DESCRIPTIONS
                resources = []
                for uri in RESOURCE_URIS:
                    resources.append({
                        "uri": uri,
                        "name": uri.replace("ida://", "").replace("/", " ").title(),
                        "description": RESOURCE_DESCRIPTIONS.get(uri, ""),
                    })
                import json
                return [{"type": "text", "text": json.dumps(resources, indent=2)}]

            # Check if this is an aliased tool
            if name in ALIASED_TOOLS:
                internal_name, mapped_args = self.tool_registry.resolve_aliased_call(name, args)
                name = internal_name
                args = mapped_args

            # Route to the actual tool function
            if name not in _REGISTERED_TOOLS:
                raise ValueError(f"Unknown tool: {name}")

            meta = _REGISTERED_TOOLS[name]
            fn = meta["fn"]

            # Coerce argument types based on function signature annotations
            # MCP protocol may pass int/float/bool parameters as strings
            sig = meta["signature"]
            coerced_args = {}
            for param_name, param in sig.parameters.items():
                if param_name == "self":
                    continue
                raw_val = args.get(param_name, param.default)
                if raw_val is param.default or raw_val is inspect.Parameter.empty:
                    coerced_args[param_name] = raw_val
                    continue
                # Get the actual type (unwrap Annotated)
                raw_type = param.annotation
                if getattr(raw_type, "__origin__", None) is typing.Annotated:
                    raw_type = typing.get_args(raw_type)[0]
                # Coerce string to int/float/bool
                if raw_type is int and isinstance(raw_val, str):
                    try:
                        coerced_args[param_name] = int(raw_val)
                    except ValueError:
                        coerced_args[param_name] = raw_val
                elif raw_type is float and isinstance(raw_val, str):
                    try:
                        coerced_args[param_name] = float(raw_val)
                    except ValueError:
                        coerced_args[param_name] = raw_val
                elif raw_type is bool and isinstance(raw_val, str):
                    coerced_args[param_name] = raw_val.lower() in ("true", "1", "yes")
                else:
                    coerced_args[param_name] = raw_val

            # Call the tool function with coerced arguments
            if asyncio.iscoroutinefunction(fn):
                result = await fn(**coerced_args)
            else:
                result = fn(**coerced_args)

            # Format result for MCP
            if isinstance(result, list):
                if not result:
                    return [{"type": "text", "text": "[]"}]
                return [{"type": "text", "text": str(item)} for item in result]
            elif isinstance(result, dict):
                import json
                return [{"type": "text", "text": json.dumps(result, indent=2)}]
            else:
                return [{"type": "text", "text": str(result)}]

        # Register resource handlers
        @self.server.list_resources()
        async def handle_list_resources() -> list[dict]:
            resources = []
            for uri in RESOURCE_URIS:
                resources.append({
                    "uri": uri,
                    "name": uri.replace("ida://", "").replace("/", " ").title(),
                    "description": RESOURCE_DESCRIPTIONS.get(uri, ""),
                    "mimeType": "application/json",
                })
            return resources

        @self.server.read_resource()
        async def handle_read_resource(uri: str) -> list[dict]:
            # MCP SDK passes AnyUrl objects; convert to string
            uri_str = str(uri)
            result = await resolve_resource(uri_str)
            # Return in MCP SDK's expected format: list of content items
            text = result.get("text", json.dumps(result.get("error", "Unknown error")))
            return [{
                "uri": uri_str,
                "mimeType": result.get("mimeType", "application/json"),
                "text": text,
            }]

    async def run_stdio(self) -> None:
        """Run the server using stdio transport."""
        from mcp.server.stdio import stdio_server
        from mcp.types import ServerCapabilities, ToolsCapability, ResourcesCapability

        async with stdio_server() as (read_stream, write_stream):
            await self.server.run(
                read_stream,
                write_stream,
                InitializationOptions(
                    server_name="IDAPro-MCP",
                    server_version="0.1.0",
                    capabilities=ServerCapabilities(
                        tools=ToolsCapability(),
                        resources=ResourcesCapability(),
                    ),
                ),
            )

    async def run_http(self, host: str = "127.0.0.1", port: int = 8744) -> None:
        """Run the server using HTTP/SSE transport."""
        from mcp.server.sse import SseServerTransport
        from mcp.types import ServerCapabilities, ToolsCapability, ResourcesCapability
        from starlette.applications import Starlette
        from starlette.routing import Mount, Route
        import uvicorn

        sse = SseServerTransport("/messages/")

        async def handle_sse(request):
            async with sse.connect_sse(
                request.scope, request.receive, request._send
            ) as (read_stream, write_stream):
                await self.server.run(
                    read_stream,
                    write_stream,
                    InitializationOptions(
                        server_name="IDAPro-MCP",
                        server_version="0.1.0",
                        capabilities=ServerCapabilities(
                            tools=ToolsCapability(),
                            resources=ResourcesCapability(),
                        ),
                    ),
                )

        app = Starlette(
            routes=[
                Route("/sse", endpoint=handle_sse),
                Mount("/messages/", app=sse.handle_post_message),
            ],
        )

        config = uvicorn.Config(app, host=host, port=port, log_level="info")
        server = uvicorn.Server(config)
        await server.serve()

    async def start(self) -> None:
        """Start the supervisor."""
        await self.supervisor.start()

    async def stop(self) -> None:
        """Stop the server and clean up."""
        await self.supervisor.stop()
        await self.session_manager.close_all_sessions()


def create_server(unsafe: bool = False, tool_mode: str = "dynamic") -> IDAProMCPServer:
    """Create and return an IDAPro-MCP server instance."""
    return IDAProMCPServer(unsafe=unsafe, tool_mode=tool_mode)
