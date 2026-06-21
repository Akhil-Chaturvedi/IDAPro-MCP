"""
Session manager for idalib subprocesses.

Manages the lifecycle of idalib subprocesses, including spawning,
monitoring, and terminating sessions.
"""

from __future__ import annotations

import asyncio
import os
import signal
import subprocess
import sys
import time
from typing import Any, Optional

from ..utils import generate_instance_id
from ..zeromcp import JsonRpcClient


class IdalibSession:
    """Represents a single idalib subprocess session."""

    def __init__(
        self,
        instance_id: str,
        binary_path: str,
        process: subprocess.Popen,
        host: str,
        port: int,
    ):
        self.instance_id = instance_id
        self.binary_path = binary_path
        self.process = process
        self.host = host
        self.port = port
        self.rpc = JsonRpcClient(host, port)
        self.created_at = time.time()
        self.last_active = time.time()
        self.binary_name = os.path.basename(binary_path) if binary_path else ""

    async def call(self, method: str, *params) -> Any:
        """Make a JSON-RPC call to this session."""
        self.last_active = time.time()
        return await self.rpc.call(method, *params)

    def is_alive(self) -> bool:
        """Check if the subprocess is still running."""
        return self.process.poll() is None

    def terminate(self) -> None:
        """Terminate the subprocess."""
        if self.is_alive():
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=2)

    def get_info(self) -> dict:
        """Get session info dict."""
        return {
            "instance_id": self.instance_id,
            "binary_path": self.binary_path,
            "binary_name": self.binary_name,
            "host": self.host,
            "port": self.port,
            "created_at": self.created_at,
            "last_active": self.last_active,
            "alive": self.is_alive(),
        }


class IdalibSessionManager:
    """Manages multiple idalib subprocess sessions."""

    def __init__(self):
        self._sessions: dict[str, IdalibSession] = {}
        self._lock = asyncio.Lock()
        self._ida_python: Optional[str] = None

    @staticmethod
    def _pick_port() -> int:
        """Pick a free TCP port."""
        import socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    def _find_ida_python(self) -> Optional[str]:
        """Find IDA Pro's Python executable."""
        if self._ida_python:
            return self._ida_python

        # Common IDA Python paths
        candidates = []

        if sys.platform == "win32":
            program_files = os.environ.get("PROGRAMFILES", "C:/Program Files")
            program_files_x86 = os.environ.get("PROGRAMFILES(X86)", "C:/Program Files (x86)")

            for base in [program_files, program_files_x86]:
                for ver in ["9.3", "9.2", "9.1", "9.0", "8.4", "8.3"]:
                    # Standard "IDA Pro" naming
                    candidates.append(
                        os.path.join(base, f"IDA Pro {ver}", "python", "python.exe")
                    )
                    candidates.append(
                        os.path.join(base, f"IDA Pro {ver}", "idapys.exe")
                    )
                    # "IDA Professional" naming (used in 9.3+)
                    candidates.append(
                        os.path.join(base, f"IDA Professional {ver}", "python", "python.exe")
                    )
                    candidates.append(
                        os.path.join(base, f"IDA Professional {ver}", "idapys.exe")
                    )
        elif sys.platform == "darwin":
            for ver in ["9.1", "9.0", "8.4", "8.3"]:
                candidates.append(
                    f"/Applications/IDA Pro {ver}/ida.app/Contents/MacOS/python"
                )
        else:  # Linux
            for ver in ["9.1", "9.0", "8.4", "8.3"]:
                candidates.append(f"/opt/idapro-{ver}/python")
                candidates.append(f"/opt/idapro-{ver}/idapys")

        for candidate in candidates:
            if os.path.isfile(candidate):
                self._ida_python = candidate
                return candidate

        # Fall back to current Python (for testing)
        return sys.executable

    async def open_session(
        self,
        binary_path: str,
        run_auto_analysis: bool = True,
        build_caches: bool = True,
        init_hexrays: bool = True,
        idle_ttl_sec: int = 300,
    ) -> dict:
        """Open a new idalib session for a binary.

        Args:
            binary_path: Path to the binary to analyze
            run_auto_analysis: Run automatic analysis
            build_caches: Build core caches
            init_hexrays: Initialize Hex-Rays decompiler
            idle_ttl_sec: Idle time-to-live before auto-termination

        Returns:
            Session info dict with instance_id
        """
        if not os.path.isfile(binary_path):
            return {"error": f"Binary not found: {binary_path}"}

        instance_id = generate_instance_id()

        # Pre-allocate a free port so we can return immediately
        port = self._pick_port()

        # Find IDA Python
        ida_python = self._find_ida_python()

        # Build command with pre-allocated port
        # Handle both boolean False and string "false" (MCP schema converts bool to string)
        skip_auto = False
        if isinstance(run_auto_analysis, bool) and not run_auto_analysis:
            skip_auto = True
        elif isinstance(run_auto_analysis, str) and run_auto_analysis.lower() in ("false", "0", "no"):
            skip_auto = True
        cmd = [
            ida_python,
            "-m", "IDAPro_MCP.idalib.server",
            binary_path,
            "--instance-id", instance_id,
            "--port", str(port),
        ]
        if skip_auto:
            cmd.append("--no-auto-analysis")

        try:
            # Start subprocess — don't wait for it to be ready
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )

            # Create session immediately with the pre-allocated port
            session = IdalibSession(
                instance_id=instance_id,
                binary_path=binary_path,
                process=process,
                host="127.0.0.1",
                port=port,
            )

            async with self._lock:
                self._sessions[instance_id] = session

            # Brief wait for subprocess HTTP server to start (up to 30s)
            import socket
            deadline = time.time() + 30.0
            while time.time() < deadline:
                try:
                    s = socket.create_connection(("127.0.0.1", port), timeout=0.5)
                    s.close()
                    break
                except (OSError, socket.timeout):
                    if process.poll() is not None:
                        break
                    await asyncio.sleep(0.2)

            return session.get_info()

        except Exception as e:
            return {"error": f"Failed to start idalib: {e}"}

    async def close_session(self, instance_id: str) -> bool:
        """Close a specific session."""
        async with self._lock:
            session = self._sessions.pop(instance_id, None)
            if session:
                session.terminate()
                return True
            return False

    async def close_all_sessions(self) -> int:
        """Close all sessions. Returns count closed."""
        async with self._lock:
            count = len(self._sessions)
            for session in self._sessions.values():
                session.terminate()
            self._sessions.clear()
            return count

    def list_sessions(self) -> list[dict]:
        """List all open sessions."""
        return [s.get_info() for s in self._sessions.values()]

    def get_session(self, instance_id: str) -> Optional[IdalibSession]:
        """Get a specific session by ID."""
        return self._sessions.get(instance_id)

    async def call_on_session(self, instance_id: str, method: str, *params) -> Any:
        """Call a method on a specific session."""
        session = self.get_session(instance_id)
        if not session:
            raise ValueError(f"Session not found: {instance_id}")
        if not session.is_alive():
            raise ValueError(f"Session {instance_id} is not alive")
        return await session.call(method, *params)
