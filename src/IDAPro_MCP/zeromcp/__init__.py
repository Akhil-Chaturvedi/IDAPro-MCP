"""
ZeroMCP protocol implementation — lightweight JSON-RPC over stdio/HTTP.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Optional


class JsonRpcError(Exception):
    """JSON-RPC error."""
    def __init__(self, code: int, message: str, data: Any = None):
        self.code = code
        self.message = message
        self.data = data
        super().__init__(f"JSON-RPC error {code}: {message}")


class JsonRpcRequest:
    """A JSON-RPC request."""
    def __init__(self, method: str, params: Any = None, id: Any = None):
        self.method = method
        self.params = params
        self.id = id

    def to_dict(self) -> dict:
        d: dict = {
            "jsonrpc": "2.0",
            "method": self.method,
        }
        if self.params is not None:
            d["params"] = self.params
        if self.id is not None:
            d["id"] = self.id
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict())


class JsonRpcResponse:
    """A JSON-RPC response."""
    def __init__(self, result: Any = None, error: Optional[dict] = None, id: Any = None):
        self.result = result
        self.error = error
        self.id = id

    @classmethod
    def from_dict(cls, d: dict) -> JsonRpcResponse:
        return cls(
            result=d.get("result"),
            error=d.get("error"),
            id=d.get("id"),
        )

    def to_dict(self) -> dict:
        d: dict = {"jsonrpc": "2.0"}
        if self.error is not None:
            d["error"] = self.error
        else:
            d["result"] = self.result
        if self.id is not None:
            d["id"] = self.id
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    def is_error(self) -> bool:
        return self.error is not None


class JsonRpcClient:
    """JSON-RPC client for communicating with IDA subprocesses."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self.host = host
        self.port = port
        self._request_id = 0

    def _next_id(self) -> int:
        self._request_id += 1
        return self._request_id

    async def call(self, method: str, *params) -> Any:
        """Make a JSON-RPC call via HTTP."""
        import httpx

        request = JsonRpcRequest(method, params, id=self._next_id())
        url = f"http://{self.host}:{self.port}/api/rpc"

        async with httpx.AsyncClient() as client:
            response = await client.post(
                url,
                json=request.to_dict(),
                headers={"Content-Type": "application/json"},
                timeout=30.0,
            )
            response.raise_for_status()
            result = JsonRpcResponse.from_dict(response.json())

            if result.is_error():
                raise JsonRpcError(
                    result.error["code"],
                    result.error["message"],
                    result.error.get("data"),
                )
            return result.result


class StdioTransport:
    """JSON-RPC transport over stdio (for MCP protocol)."""

    def __init__(self):
        self._buffer = ""

    async def read_message(self) -> Optional[dict]:
        """Read a JSON-RPC message from stdin."""
        while True:
            line = sys.stdin.readline()
            if not line:
                return None

            # MCP uses newline-delimited JSON
            line = line.strip()
            if not line:
                continue

            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue

    async def send_message(self, message: dict) -> None:
        """Send a JSON-RPC message to stdout."""
        content = json.dumps(message)
        sys.stdout.write(content + "\n")
        sys.stdout.flush()
