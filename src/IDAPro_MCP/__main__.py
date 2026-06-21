"""
CLI entry point for the IDAPro-MCP server.

Usage:
    IDAPro-MCP                    # Run with stdio transport
    IDAPro-MCP --unsafe           # Enable unsafe (debugger) tools
    IDAPro-MCP --http             # Run with HTTP/SSE transport
    IDAPro-MCP --http --port 8744 # Custom port
"""

from __future__ import annotations

import argparse
import asyncio
import sys


def main() -> None:
    """Main entry point for the IDAPro-MCP server."""
    parser = argparse.ArgumentParser(
        description="IDAPro-MCP Server — Headless binary analysis with multi-instance support"
    )
    parser.add_argument(
        "--unsafe",
        action="store_true",
        help="Enable unsafe operations (debugger, destructive tools)",
    )
    parser.add_argument(
        "--http",
        action="store_true",
        help="Use HTTP/SSE transport instead of stdio",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host to bind HTTP server to (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8744,
        help="Port for HTTP server (default: 8744)",
    )
    parser.add_argument(
        "--install",
        action="store_true",
        help="Install the IDA Pro plugin",
    )
    parser.add_argument(
        "--uninstall",
        action="store_true",
        help="Uninstall the IDA Pro plugin",
    )
    parser.add_argument(
        "--tool-mode",
        choices=["dynamic", "aliased", "full"],
        default="dynamic",
        help="Tool exposure mode: 'dynamic' (default, 3 tools initially), 'aliased' (5 meta-tools), 'full' (all 247 tools)",
    )

    args = parser.parse_args()

    if args.install:
        _install_plugin()
        return
    if args.uninstall:
        _uninstall_plugin()
        return

    # Run the server
    asyncio.run(_run_server(args))


async def _run_server(args: argparse.Namespace) -> None:
    """Run the MCP server."""
    from .server import create_server

    server = create_server(unsafe=args.unsafe, tool_mode=args.tool_mode)
    await server.start()

    try:
        if args.http:
            print(f"Starting IDAPro-MCP server on http://{args.host}:{args.port}/sse")
            await server.run_http(host=args.host, port=args.port)
        else:
            await server.run_stdio()
    finally:
        await server.stop()


def _install_plugin() -> None:
    """Install the IDA Pro plugin."""
    import shutil
    from pathlib import Path

    # Determine plugin directory
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA", "")
        plugin_dir = Path(appdata) / "Hex-Rays" / "IDA Pro" / "plugins"
    elif sys.platform == "darwin":
        plugin_dir = Path.home() / ".idapro" / "plugins"
    else:
        plugin_dir = Path.home() / ".idapro" / "plugins"

    plugin_dir.mkdir(parents=True, exist_ok=True)

    # Copy plugin files
    plugin_src = Path(__file__).parent / "ida_plugin.py"
    if plugin_src.exists():
        shutil.copy2(plugin_src, plugin_dir / "idapro_mcp_plugin.py")
        print(f"Installed plugin to {plugin_dir}")
    else:
        print("Plugin source not found. Creating plugin stub...")
        _create_plugin_stub(plugin_dir)

    print("Installation complete!")


def _uninstall_plugin() -> None:
    """Uninstall the IDA Pro plugin."""
    from pathlib import Path

    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA", "")
        plugin_dir = Path(appdata) / "Hex-Rays" / "IDA Pro" / "plugins"
    elif sys.platform == "darwin":
        plugin_dir = Path.home() / ".idapro" / "plugins"
    else:
        plugin_dir = Path.home() / ".idapro" / "plugins"

    plugin_file = plugin_dir / "idapro_mcp_plugin.py"
    if plugin_file.exists():
        plugin_file.unlink()
        print(f"Removed plugin from {plugin_file}")
    else:
        print("Plugin not found")

    print("Uninstallation complete!")


def _create_plugin_stub(plugin_dir: Path) -> None:
    """Create a stub plugin file."""
    plugin_path = plugin_dir / "idapro_mcp_plugin.py"
    plugin_content = '''
"""
IDAPro-MCP Plugin — Connects IDA Pro GUI to the MCP server.

This plugin registers the current IDA Pro instance with the MCP server,
allowing the server to route tool calls to this instance.
"""

import os
import json
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler

import idaapi
import ida_kernwin

PLUGIN_NAME = "IDAPro-MCP"
PLUGIN_VERSION = "0.1.0"
PLUGIN_HOST = "127.0.0.1"
PLUGIN_PORT = 0  # Auto-assign


class MCPPluginHandler(BaseHTTPRequestHandler):
    """HTTP handler for MCP plugin requests."""

    def do_POST(self):
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length)
        data = json.loads(body)

        method = data.get("method", "")
        params = data.get("params", [])
        req_id = data.get("id")

        try:
            result = self._handle(method, params)
            response = {"jsonrpc": "2.0", "result": result, "id": req_id}
        except Exception as e:
            response = {
                "jsonrpc": "2.0",
                "error": {"code": -32000, "message": str(e)},
                "id": req_id,
            }

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(response).encode())

    def _handle(self, method, params):
        if method == "ping":
            return "pong"
        if method == "get_metadata":
            return {
                "path": idaapi.get_input_file_path(),
                "processor": idaapi.get_processor_name(),
            }
        raise ValueError(f"Unknown method: {method}")

    def log_message(self, format, *args):
        pass


class IDAProMCPPlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_KEEP
    comment = "IDAPro-MCP Plugin"
    help = "Connects IDA Pro to the MCP server"
    wanted_name = PLUGIN_NAME
    wanted_hotkey = ""

    def init(self):
        ida_kernwin.info(f"{PLUGIN_NAME} v{PLUGIN_VERSION} initialized")
        return idaapi.PLUGIN_KEEP

    def run(self, arg):
        self._start_server()

    def term(self):
        if hasattr(self, "_server"):
            self._server.shutdown()

    def _start_server(self):
        server = HTTPServer((PLUGIN_HOST, PLUGIN_PORT), MCPPluginHandler)
        port = server.server_address[1]

        # Register with MCP server
        self._register_with_mcp(port)

        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self._server = server

        ida_kernwin.info(f"{PLUGIN_NAME} server started on port {port}")

    def _register_with_mcp(self, port):
        """Register this instance with the MCP server's file registry."""
        registry_dir = os.path.join(
            os.environ.get("APPDATA", os.path.expanduser("~")),
            ".idapro_mcp", "instances"
        )
        os.makedirs(registry_dir, exist_ok=True)

        import random
        import string
        instance_id = "".join(random.choices(string.ascii_lowercase + string.digits, k=4))

        data = {
            "instance_id": instance_id,
            "metadata": {
                "host": PLUGIN_HOST,
                "port": port,
                "binary_path": idaapi.get_input_file_path(),
                "binary_name": os.path.basename(idaapi.get_input_file_path() or ""),
                "type": "gui_plugin",
            },
            "last_seen": time.time(),
            "registered_at": time.time(),
        }

        with open(os.path.join(registry_dir, f"{instance_id}.json"), "w") as f:
            json.dump(data, f)


def PLUGIN_ENTRY():
    return IDAProMCPPlugin()
'''
    with open(plugin_path, "w") as f:
        f.write(plugin_content)
    print(f"Created plugin stub at {plugin_path}")


if __name__ == "__main__":
    main()
