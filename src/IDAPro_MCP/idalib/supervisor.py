"""
Subprocess supervisor for idalib sessions.

Handles subprocess lifecycle, health monitoring, and idle timeout.
"""

from __future__ import annotations

import asyncio
import time
from typing import Optional

from .session_manager import IdalibSessionManager


class IdalibSupervisor:
    """Supervises idalib subprocesses with health monitoring and idle timeout."""

    def __init__(
        self,
        session_manager: IdalibSessionManager,
        health_check_interval: float = 30.0,
        default_idle_ttl: float = 300.0,
    ):
        self.session_manager = session_manager
        self.health_check_interval = health_check_interval
        self.default_idle_ttl = default_idle_ttl
        self._task: Optional[asyncio.Task] = None
        self._running = False

    async def start(self) -> None:
        """Start the supervisor background task."""
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        """Stop the supervisor."""
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _run(self) -> None:
        """Main supervisor loop."""
        while self._running:
            try:
                await self._health_check()
                await asyncio.sleep(self.health_check_interval)
            except asyncio.CancelledError:
                break
            except Exception:
                pass

    async def _health_check(self) -> None:
        """Check health of all sessions and clean up stale ones."""
        now = time.time()
        sessions = self.session_manager.list_sessions()

        for info in sessions:
            instance_id = info["instance_id"]
            session = self.session_manager.get_session(instance_id)

            if not session:
                continue

            # Check if process is alive
            if not session.is_alive():
                await self.session_manager.close_session(instance_id)
                continue

            # Check idle timeout
            idle_time = now - session.last_active
            if idle_time > self.default_idle_ttl:
                await self.session_manager.close_session(instance_id)
                continue
