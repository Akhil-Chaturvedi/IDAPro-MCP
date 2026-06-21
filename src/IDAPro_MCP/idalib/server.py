"""
idalib subprocess server — runs inside IDA Pro's Python environment.

Each binary gets its own idalib subprocess. This server handles
JSON-RPC requests from the MCP server and executes them using
IDAPython/ida-domain API.

Thread safety: IDA C extensions (ida_*) can only be called from the
main thread. The HTTP server runs on a daemon thread. A request queue
bridges this gap: HTTP handler queues operations, main thread processes
them, results are returned via a future.
"""

from __future__ import annotations

import json
import os
import sys
import traceback
import threading
import queue
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Any, Optional
import functools


# Thread-safe request queue for main-thread IDA operations
# After open_database(), the main thread enters a processing loop
# instead of blocking on join(). HTTP handler threads queue requests,
# main thread processes them and signals completion.
_ida_request_queue: queue.Queue = queue.Queue()
_ida_response_events: dict[int, threading.Event] = {}
_ida_response_results: dict[int, Any] = {}
_ida_queue_lock: threading.Lock = threading.Lock()


def _run_on_main_thread(func, *args, **kwargs):
    """Queue an IDA operation to run on the main thread and wait for result.
    
    IDA C extensions (ida_*) can only be called from the main thread.
    This function queues the operation and blocks the calling thread
    until the main thread processes it.
    
    Returns the result of the function, or raises the exception.
    """
    req_id = id(func)
    event = threading.Event()
    with _ida_queue_lock:
        _ida_response_events[req_id] = event
    _ida_request_queue.put((req_id, func, args, kwargs))
    event.wait()
    with _ida_queue_lock:
        result = _ida_response_results.pop(req_id, None)
        error = _ida_response_results.pop(f"{req_id}_error", None)
        _ida_response_events.pop(req_id, None)
    if error:
        raise error
    return result


def _process_ida_queue():
    """Process all pending IDA operations on the main thread.
    
    Call this in a loop from the main thread after open_database().
    """
    processed = 0
    while not _ida_request_queue.empty():
        try:
            req_id, func, args, kwargs = _ida_request_queue.get_nowait()
            try:
                result = func(*args, **kwargs)
                with _ida_queue_lock:
                    _ida_response_results[req_id] = result
            except Exception as e:
                with _ida_queue_lock:
                    _ida_response_results[f"{req_id}_error"] = e
            finally:
                event = _ida_response_events.get(req_id)
                if event:
                    event.set()
                processed += 1
        except queue.Empty:
            break
    return processed


class IdalibRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler for idalib JSON-RPC."""

    # Shared state across all requests
    server_state: dict = {
        "db": None,  # ida_domain database object
        "binary_path": None,
        "instance_id": None,
        "metadata": None,  # Cached metadata (collected on main thread)
        "cache": {},  # Cached data (functions, segments, strings, etc.)
    }

    def do_POST(self):
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length)
        data = json.loads(body)

        method = data.get("method", "")
        params = data.get("params", [])
        req_id = data.get("id")

        try:
            result = self._handle_method(method, params)
            response = {"jsonrpc": "2.0", "result": result, "id": req_id}
        except Exception as e:
            response = {
                "jsonrpc": "2.0",
                "error": {
                    "code": -32000,
                    "message": str(e),
                    "data": traceback.format_exc(),
                },
                "id": req_id,
            }

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(response).encode())

    def _handle_method(self, method: str, params: list) -> Any:
        """Route method calls to appropriate handlers."""
        handlers = {
            # Core
            "ping": lambda: "pong",
            "get_instance_id": self._get_instance_id,
            "get_binary_path": self._get_binary_path,
            "get_metadata": self._get_metadata,
            "close": self._close,
            # Functions
            "list_functions": self._list_functions,
            "get_function": self._get_function,
            "get_function_count": self._get_function_count,
            "get_function_by_name": self._get_function_by_name,
            "get_functions_in_range": self._get_functions_in_range,
            "get_function_flags": self._get_function_flags,
            "get_function_signature": self._get_function_signature,
            "get_function_comment": self._get_function_comment,
            "get_function_bounds": self._get_function_bounds,
            "get_local_variables": self._get_local_variables,
            "create_function": self._create_function,
            "delete_function": self._delete_function,
            "set_function_name": self._set_function_name,
            "set_function_comment": self._set_function_comment,
            # Disassembly & Decompilation
            "get_disassembly": self._get_disassembly,
            "get_pseudocode": self._get_pseudocode,
            "get_microcode": self._get_microcode,
            "get_flowchart": self._get_flowchart,
            "get_basic_blocks": self._get_basic_blocks,
            # Instructions
            "get_instruction": self._get_instruction,
            "get_instructions": self._get_instructions,
            "get_operands": self._get_operands,
            # Memory
            "get_bytes": self._get_bytes,
            "get_int": self._get_int,
            "get_string": self._get_string,
            "patch_bytes": self._patch_bytes,
            "patch_asm": self._patch_asm,
            # Segments
            "get_segments": self._get_segments,
            "get_segment_at": self._get_segment_at,
            # Xrefs
            "get_xrefs_to": self._get_xrefs_to,
            "get_xrefs_from": self._get_xrefs_from,
            "get_callers": self._get_callers,
            "get_callees": self._get_callees,
            # Strings
            "get_strings": self._get_strings,
            "get_strings_in_range": self._get_strings_in_range,
            # Names
            "get_name": self._get_name,
            "set_name": self._set_name,
            "delete_name": self._delete_name,
            # Comments
            "get_comment": self._get_comment,
            "set_comment": self._set_comment,
            "delete_comment": self._delete_comment,
            # Entries
            "get_entry_points": self._get_entry_points,
            # Types
            "get_types": self._get_types,
            "get_type_by_name": self._get_type_by_name,
            "declare_type": self._declare_type,
            "apply_type": self._apply_type,
            # Imports
            "get_imports": self._get_imports,
            # Heads
            "get_heads": self._get_heads,
            # Search
            "find_bytes": self._find_bytes,
            "find_text": self._find_text,
            "find_immediate": self._find_immediate,
            "find_regex": self._find_regex,
            # Analysis
            "analyze_function": self._analyze_function,
            "survey_binary": self._survey_binary,
            "wait_auto_analysis": self._wait_auto_analysis,
            # Python execution
            "py_eval": self._py_eval,
            "py_exec_file": self._py_exec_file,
        }

        handler = handlers.get(method)
        if handler is None:
            raise ValueError(f"Unknown method: {method}")

        return handler(*params)

    def _get_db(self):
        """Get or initialize the ida_domain database object.

        Uses idapro (IDA 9.3+ headless library) if available, otherwise
        falls back to ida_domain or raw IDAPython.

        Returns None when using idapro — the standard ida_* modules
        are used directly via the fallback paths in each method.
        """
        if self.server_state["db"] is None:
            idapro_available = False
            try:
                import idapro
                idapro_available = True
            except ImportError:
                pass

            if idapro_available:
                self.server_state["db"] = "idapro"  # sentinel
            else:
                try:
                    from ida_domain import Database
                    self.server_state["db"] = Database()
                except ImportError:
                    self.server_state["db"] = None
        # Return None when using idapro — fallback code uses ida_* modules
        if self.server_state["db"] == "idapro":
            return None
        return self.server_state["db"]

    # ---- Core Methods ----

    def _get_instance_id(self) -> str:
        return self.server_state.get("instance_id", "")

    def _get_binary_path(self) -> str:
        return self.server_state.get("binary_path", "")

    def _check_db_ready(self) -> bool:
        """Check if the database has finished loading."""
        return self.server_state.get("db_ready", False)

    def _loading_response(self):
        """Return a standard 'still loading' response for any tool."""
        return {"status": "loading", "message": "Binary is still being loaded and analyzed. Please wait..."}

    def _get_metadata(self) -> dict:
        # Use cached metadata (collected on main thread) if available
        cached = self.server_state.get("metadata")
        if cached is not None:
            return cached
        db = self._get_db()
        if db:
            meta = {
                "path": str(getattr(db, "input_file_path", "")),
                "architecture": str(getattr(db, "architecture", "")),
                "bitness": getattr(db, "bitness", 0),
                "function_count": len(db.functions) if hasattr(db, "functions") else 0,
            }
            self.server_state["metadata"] = meta
            return meta
        # Check if database is still loading
        if not self._check_db_ready():
            return {"status": "loading", "message": "Binary is still being loaded and analyzed. Please wait..."}
        # DB is ready but no cache — return basic info from server_state
        return {
            "path": self.server_state.get("binary_path", ""),
            "status": "ready",
            "note": "Metadata cache not available from HTTP handler thread. Use main-thread cached tools.",
        }

    def _close(self) -> dict:
        import ida_loader
        ida_loader.exit_save_database()
        return {"ok": True}

    # ---- Function Methods ----

    def _list_functions(self, offset: int = 0, count: int = 100) -> list[dict]:
        # Ensure int types (JSON-RPC may pass strings)
        offset = int(offset)
        count = int(count)
        # Use cached data (collected on main thread) if available
        cached = self.server_state.get("cache", {}).get("functions")
        if cached is not None:
            return cached[offset:offset + count]
        db = self._get_db()
        if db:
            results = []
            for i, func in enumerate(db.functions):
                if i < offset:
                    continue
                if len(results) >= count:
                    break
                results.append({
                    "start_ea": hex(func.start_ea),
                    "end_ea": hex(func.end_ea),
                    "name": db.functions.get_name(func),
                })
            return results
        if not self._check_db_ready():
            return self._loading_response()
        # Fall back to main-thread request queue for idapro sessions
        return _run_on_main_thread(self._list_functions_impl, offset, count)

    def _get_function(self, addr: str) -> Optional[dict]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                return {
                    "start_ea": hex(func.start_ea),
                    "end_ea": hex(func.end_ea),
                    "name": db.functions.get_name(func),
                }
            return None
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_function_impl, ea)

    def _get_function_impl(self, ea: int) -> Optional[dict]:
        import ida_funcs
        func = ida_funcs.get_func(ea)
        if func:
            return {
                "start_ea": hex(func.start_ea),
                "end_ea": hex(func.end_ea),
                "name": ida_funcs.get_func_name(ea),
            }
        return None

    def _list_functions_impl(self, offset: int = 0, count: int = 100) -> list[dict]:
        import idautils
        import ida_funcs
        # Ensure int types (JSON-RPC may pass strings through the queue)
        offset = int(offset)
        count = int(count)
        results = []
        for i, ea in enumerate(idautils.Functions()):
            if i < offset:
                continue
            if len(results) >= count:
                break
            func = ida_funcs.get_func(ea)
            if func:
                results.append({
                    "start_ea": hex(func.start_ea),
                    "end_ea": hex(func.end_ea),
                    "name": ida_funcs.get_func_name(ea),
                })
        return results

    def _get_function_count(self) -> int:
        db = self._get_db()
        if db:
            return len(db.functions)
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_function_count_impl)

    def _get_function_count_impl(self) -> int:
        import idautils
        return len(list(idautils.Functions()))

    def _get_function_by_name(self, name: str) -> Optional[dict]:
        db = self._get_db()
        if db:
            func = db.functions.get_function_by_name(name)
            if func:
                return {
                    "start_ea": hex(func.start_ea),
                    "end_ea": hex(func.end_ea),
                    "name": db.functions.get_name(func),
                }
            return None
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_function_by_name_impl, name)

    def _get_function_by_name_impl(self, name: str) -> Optional[dict]:
        import ida_name
        import ida_funcs
        ea = ida_name.get_name_ea(ida_idaapi.BADADDR, name)
        if ea != ida_idaapi.BADADDR:
            func = ida_funcs.get_func(ea)
            if func:
                return {
                    "start_ea": hex(func.start_ea),
                    "end_ea": hex(func.end_ea),
                    "name": ida_funcs.get_func_name(ea),
                }
        return None

    def _get_functions_in_range(self, start: str, end: str) -> list[dict]:
        start_ea = int(start, 16) if start.startswith("0x") else int(start)
        end_ea = int(end, 16) if end.startswith("0x") else int(end)
        db = self._get_db()
        if db:
            results = []
            for func in db.functions.get_between(start_ea, end_ea):
                results.append({
                    "start_ea": hex(func.start_ea),
                    "end_ea": hex(func.end_ea),
                    "name": db.functions.get_name(func),
                })
            return results
        if not self._check_db_ready():
            return self._loading_response()
        import idautils
        results = []
        for ea in idautils.Functions():
            func = ida_funcs.get_func(ea)
            if func and func.start_ea >= start_ea and func.end_ea <= end_ea:
                results.append({
                    "start_ea": hex(func.start_ea),
                    "end_ea": hex(func.end_ea),
                    "name": ida_funcs.get_func_name(ea),
                })
        return results

    def _get_function_flags(self, addr: str) -> dict:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                flags = db.functions.get_flags(func)
                return {
                    "flags": [f.name for f in flags],
                    "is_thunk": "THUNK" in str(flags),
                    "is_library": "LIB" in str(flags),
                    "is_noreturn": "NORET" in str(flags),
                    "is_far": "FAR" in str(flags),
                }
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_function_flags_impl, ea)

    def _get_function_flags_impl(self, ea: int) -> dict:
        import ida_funcs
        func = ida_funcs.get_func(ea)
        if not func:
            return {}
        flags = func.flags
        return {
            "flags": hex(flags),
            "is_thunk": bool(flags & ida_funcs.FUNC_THUNK),
            "is_library": bool(flags & ida_funcs.FUNC_LIB),
            "is_noreturn": bool(flags & ida_funcs.FUNC_NORET),
            "is_far": bool(flags & ida_funcs.FUNC_FAR),
        }

    def _get_function_signature(self, addr: str) -> Optional[str]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                return db.functions.get_signature(func)
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_function_signature_impl, ea)

    def _get_function_signature_impl(self, ea: int) -> Optional[str]:
        import ida_funcs
        import ida_typeinf
        func = ida_funcs.get_func(ea)
        if func:
            tif = ida_typeinf.tinfo_t()
            if ida_typeinf.guess_tinfo(tif, func):
                return str(tif)
        return None

    def _get_function_comment(self, addr: str) -> Optional[str]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                return db.functions.get_comment(func)
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_function_comment_impl, ea)

    def _get_function_comment_impl(self, ea: int) -> Optional[str]:
        import ida_funcs
        func = ida_funcs.get_func(ea)
        if func:
            return ida_funcs.get_func_cmt(func, False)
        return None

    def _get_function_bounds(self, addr: str) -> Optional[dict]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                return {
                    "start_ea": hex(func.start_ea),
                    "end_ea": hex(func.end_ea),
                    "size": func.end_ea - func.start_ea,
                }
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_function_bounds_impl, ea)

    def _get_function_bounds_impl(self, ea: int) -> Optional[dict]:
        import ida_funcs
        func = ida_funcs.get_func(ea)
        if func:
            return {
                "start_ea": hex(func.start_ea),
                "end_ea": hex(func.end_ea),
                "size": func.end_ea - func.start_ea,
            }
        return None

    def _get_local_variables(self, addr: str) -> list[dict]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                results = []
                for lvar in db.functions.get_local_variables(func):
                    results.append({
                        "name": lvar.name,
                        "type": lvar.type_str,
                        "is_argument": lvar.is_argument,
                    })
                return results
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_local_variables_impl, ea)

    def _get_local_variables_impl(self, ea: int) -> list[dict]:
        import ida_funcs
        import ida_hexrays
        func = ida_funcs.get_func(ea)
        if not func:
            return []
        if not ida_hexrays.init_hexrays_plugin():
            return []
        cfunc = ida_hexrays.decompile(ea)
        if not cfunc:
            return []
        results = []
        for lvar in cfunc.get_lvars():
            results.append({
                "name": lvar.name,
                "type": str(lvar.type()),
                "is_argument": lvar.is_arg_var,
            })
        return results

    def _create_function(self, addr: str, end: str = "") -> dict:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            db.functions.create(ea)
            return {"ok": True, "addr": addr}
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._create_function_impl, ea, addr)

    def _create_function_impl(self, ea: int, addr: str) -> dict:
        import ida_funcs
        ida_funcs.add_func(ea)
        return {"ok": True, "addr": addr}

    def _delete_function(self, addr: str) -> dict:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            db.functions.remove(ea)
            return {"ok": True, "addr": addr}
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._delete_function_impl, ea, addr)

    def _delete_function_impl(self, ea: int, addr: str) -> dict:
        import ida_funcs
        ida_funcs.del_func(ea)
        return {"ok": True, "addr": addr}

    def _set_function_name(self, addr: str, name: str) -> dict:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                db.functions.set_name(func, name)
                return {"ok": True}
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._set_function_name_impl, ea, name)

    def _set_function_name_impl(self, ea: int, name: str) -> dict:
        import ida_name
        ida_name.set_name(ea, name)
        return {"ok": True}

    def _set_function_comment(self, addr: str, comment: str) -> dict:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                db.functions.set_comment(func, comment)
                return {"ok": True}
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._set_function_comment_impl, ea, comment)

    def _set_function_comment_impl(self, ea: int, comment: str) -> dict:
        import ida_funcs
        ida_funcs.set_func_comment(ea, comment, False)
        return {"ok": True}

    # ---- Disassembly & Decompilation ----

    def _get_disassembly(self, addr: str, lines: int = 50) -> list[str]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                return db.functions.get_disassembly(func)[:lines]
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_disassembly_impl, ea, int(lines))

    def _get_disassembly_impl(self, ea: int, lines: int) -> list[str]:
        import idautils
        import idc
        result = []
        for insn in idautils.FuncItems(ea):
            if len(result) >= lines:
                break
            result.append(idc.GetDisasm(insn))
        return result

    def _get_pseudocode(self, addr: str) -> list[str]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                return db.functions.get_pseudocode(func)
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_pseudocode_impl, ea)

    def _get_pseudocode_impl(self, ea: int) -> list[str]:
        import ida_hexrays
        import ida_lines
        if ida_hexrays.init_hexrays_plugin():
            cfunc = ida_hexrays.decompile(ea)
            if cfunc:
                lines = []
                for line in cfunc.get_pseudocode():
                    # simpleline_t.line is a tag3 string; use tag_remove to get plain text
                    text = ida_lines.tag_remove(line.line) if hasattr(line, 'line') else str(line)
                    lines.append(text)
                return lines
        return []

    def _get_microcode(self, addr: str) -> list[str]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                return db.functions.get_microcode(func)
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_microcode_impl, ea)

    def _get_microcode_impl(self, ea: int) -> list[str]:
        import ida_funcs
        import ida_hexrays
        func = ida_funcs.get_func(ea)
        if not func:
            return []
        if not ida_hexrays.init_hexrays_plugin():
            return []
        try:
            mba = ida_hexrays.gen_microcode(func, None, None, 0, ida_hexrays.DECOMP_NO_WAIT)
            if mba:
                lines = []
                for i in range(mba.size()):
                    block = mba[i]
                    lines.append(str(block))
                return lines
        except Exception:
            pass
        return []

    def _get_flowchart(self, addr: str) -> Optional[dict]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                fc = db.functions.get_flowchart(func)
                if fc:
                    blocks = []
                    for block in fc.get_blocks():
                        blocks.append({
                            "start_ea": hex(block.start_ea),
                            "end_ea": hex(block.end_ea),
                            "type": str(block.type),
                        })
                    return {"blocks": blocks}
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_flowchart_impl, ea)

    def _get_flowchart_impl(self, ea: int) -> Optional[dict]:
        import ida_funcs
        import ida_gdl
        func = ida_funcs.get_func(ea)
        if not func:
            return None
        fc = ida_gdl.qflow_chart_t()
        fc.create("flowchart", func, func.start_ea, func.end_ea, 0)
        blocks = []
        for i in range(fc.size()):
            block = fc[i]
            blocks.append({
                "start_ea": hex(block.start_ea),
                "end_ea": hex(block.end_ea),
                "type": str(block.type) if hasattr(block, 'type') else "unknown",
            })
        return {"blocks": blocks}

    def _get_basic_blocks(self, addr: str) -> list[dict]:
        fc = self._get_flowchart(addr)
        if fc:
            return fc["blocks"]
        return []

    # ---- Instruction Methods ----

    def _get_instruction(self, addr: str) -> Optional[dict]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            insn = db.instructions.get_at(ea)
            if insn:
                return {
                    "ea": hex(insn.ea),
                    "mnemonic": db.instructions.get_mnemonic(insn),
                    "disassembly": db.instructions.get_disassembly(insn),
                    "size": insn.size,
                }
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_instruction_impl, ea)

    def _get_instruction_impl(self, ea: int) -> Optional[dict]:
        import ida_ua
        import idc
        insn = ida_ua.insn_t()
        if ida_ua.decode_insn(insn, ea):
            return {
                "ea": hex(insn.ea),
                "mnemonic": insn.get_canon_mnem(),
                "disassembly": idc.GetDisasm(ea),
                "size": insn.size,
            }
        return None

    def _get_instructions(self, addr: str, count: int = 50) -> list[dict]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                results = []
                for insn in db.functions.get_instructions(func):
                    if len(results) >= count:
                        break
                    results.append({
                        "ea": hex(insn.ea),
                        "mnemonic": db.instructions.get_mnemonic(insn),
                        "disassembly": db.instructions.get_disassembly(insn),
                    })
                return results
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_instructions_impl, ea, int(count))

    def _get_instructions_impl(self, ea: int, count: int) -> list[dict]:
        import idautils
        import ida_ua
        results = []
        for insn_ea in idautils.FuncItems(ea):
            if len(results) >= count:
                break
            insn = ida_ua.insn_t()
            if ida_ua.decode_insn(insn, insn_ea):
                results.append({
                    "ea": hex(insn.ea),
                    "mnemonic": insn.get_canon_mnem(),
                    "size": insn.size,
                })
        return results

    def _get_operands(self, addr: str) -> list[dict]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            insn = db.instructions.get_at(ea)
            if insn:
                results = []
                for op in db.instructions.get_operands(insn):
                    info = op.get_info()
                    results.append({
                        "type": str(info.get("type", "")),
                        "value": str(info.get("value", "")),
                        "address": hex(info.get("address", 0)) if info.get("address") else None,
                    })
                return results
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_operands_impl, ea)

    def _get_operands_impl(self, ea: int) -> list[dict]:
        import ida_ua
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, ea):
            return []
        results = []
        for i in range(insn.itype):
            op = insn.ops[i]
            if op.type == 0:
                break
            results.append({
                "type": str(op.type),
                "value": str(op.value) if hasattr(op, 'value') else "",
                "reg": str(op.reg) if hasattr(op, 'reg') else "",
                "addr": hex(op.addr) if hasattr(op, 'addr') and op.addr else None,
            })
        return results

    # ---- Memory Methods ----

    def _get_bytes(self, addr: str, size: int) -> str:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_bytes_impl, ea, size)

    def _get_bytes_impl(self, ea: int, size: int) -> str:
        import ida_bytes
        data = ida_bytes.get_bytes(ea, int(size))
        if data:
            return data.hex()
        return ""

    def _get_int(self, addr: str, ty: str = "u32") -> Optional[int]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_int_impl, ea, ty)

    def _get_int_impl(self, ea: int, ty: str) -> Optional[int]:
        import ida_bytes
        size_map = {"u8": 1, "u16": 2, "u32": 4, "u64": 8, "i8": 1, "i16": 2, "i32": 4, "i64": 8}
        size = size_map.get(ty, 4)
        data = ida_bytes.get_bytes(ea, size)
        if data:
            return int.from_bytes(data, "little", signed=ty.startswith("i"))
        return None

    def _get_string(self, addr: str) -> Optional[str]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_string_impl, ea)

    def _get_string_impl(self, ea: int) -> Optional[str]:
        import ida_bytes
        return ida_bytes.get_strlit_contents(ea, -1, 0)

    def _patch_bytes(self, addr: str, data: str) -> dict:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._patch_bytes_impl, ea, data)

    def _patch_bytes_impl(self, ea: int, data: str) -> dict:
        import ida_bytes
        raw = bytes.fromhex(data)
        ida_bytes.patch_bytes(ea, raw)
        return {"ok": True, "size": len(raw)}

    def _patch_asm(self, addr: str, asm: str) -> dict:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._patch_asm_impl, ea, asm)

    def _patch_asm_impl(self, ea: int, asm: str) -> dict:
        import ida_bytes
        import ida_ua
        success = ida_bytes.assemble(ea, ea, asm)
        return {"ok": bool(success)}

    # ---- Segment Methods ----

    def _get_segments(self) -> list[dict]:
        # Use cached data (collected on main thread) if available
        cached = self.server_state.get("cache", {}).get("segments")
        if cached is not None:
            return cached
        db = self._get_db()
        if db:
            results = []
            for seg in db.segments:
                results.append({
                    "start_ea": hex(seg.start_ea),
                    "end_ea": hex(seg.end_ea),
                    "name": db.segments.get_name(seg),
                    "size": db.segments.get_size(seg),
                    "bitness": db.segments.get_bitness(seg),
                    "class": db.segments.get_class(seg),
                })
            return results
        if not self._check_db_ready():
            return self._loading_response()
        # Fall back to main-thread request queue for idapro sessions
        return _run_on_main_thread(self._get_segments_impl)

    def _get_segments_impl(self) -> list[dict]:
        import ida_segment
        results = []
        for n in range(ida_segment.get_segm_qty()):
            seg = ida_segment.getnseg(n)
            if seg:
                results.append({
                    "start_ea": hex(seg.start_ea),
                    "end_ea": hex(seg.end_ea),
                    "name": ida_segment.get_segm_name(seg),
                    "size": seg.end_ea - seg.start_ea,
                    "bitness": seg.bitness,
                    "class": ida_segment.get_segm_class(seg),
                    "permissions": seg.perm,
                })
        return results

    def _get_segment_at(self, addr: str) -> Optional[dict]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            seg = db.segments.get_at(ea)
            if seg:
                return {
                    "start_ea": hex(seg.start_ea),
                    "end_ea": hex(seg.end_ea),
                    "name": db.segments.get_name(seg),
                    "size": db.segments.get_size(seg),
                }
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_segment_at_impl, ea)

    def _get_segment_at_impl(self, ea: int) -> Optional[dict]:
        import ida_segment
        seg = ida_segment.getseg(ea)
        if seg:
            return {
                "start_ea": hex(seg.start_ea),
                "end_ea": hex(seg.end_ea),
                "name": ida_segment.get_segm_name(seg),
                "size": seg.end_ea - seg.start_ea,
            }
        return None

    # ---- Xref Methods ----

    def _get_xrefs_to(self, addr: str) -> list[dict]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            results = []
            for xref in db.xrefs.to_ea(ea):
                results.append({
                    "from_ea": hex(xref.from_ea),
                    "to_ea": hex(xref.to_ea),
                    "type": str(xref.type.name) if hasattr(xref.type, "name") else str(xref.type),
                })
            return results
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_xrefs_to_impl, ea)

    def _get_xrefs_to_impl(self, ea: int) -> list[dict]:
        import ida_xref
        import idautils
        results = []
        for xref in idautils.XrefsTo(ea):
            results.append({
                "from_ea": hex(xref.frm),
                "to_ea": hex(xref.to),
                "type": str(xref.type),
            })
        return results

    def _get_xrefs_from(self, addr: str) -> list[dict]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            results = []
            for xref in db.xrefs.from_ea(ea):
                results.append({
                    "from_ea": hex(xref.from_ea),
                    "to_ea": hex(xref.to_ea),
                    "type": str(xref.type.name) if hasattr(xref.type, "name") else str(xref.type),
                })
            return results
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_xrefs_from_impl, ea)

    def _get_xrefs_from_impl(self, ea: int) -> list[dict]:
        import idautils
        results = []
        for xref in idautils.XrefsFrom(ea):
            results.append({
                "from_ea": hex(xref.frm),
                "to_ea": hex(xref.to),
                "type": str(xref.type),
            })
        return results

    def _get_callers(self, addr: str) -> list[dict]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                results = []
                for caller in db.functions.get_callers(func):
                    results.append({
                        "ea": hex(caller.start_ea),
                        "name": db.functions.get_name(caller),
                    })
                return results
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_callers_impl, ea)

    def _get_callers_impl(self, ea: int) -> list[dict]:
        import idautils
        import ida_funcs
        import ida_xref
        results = []
        for xref in idautils.XrefsTo(ea):
            if xref.type in (ida_xref.fl_CN, ida_xref.fl_CF):
                caller_func = ida_funcs.get_func(xref.frm)
                if caller_func:
                    results.append({
                        "ea": hex(caller_func.start_ea),
                        "name": ida_funcs.get_func_name(caller_func.start_ea) or "",
                    })
        return results

    def _get_callees(self, addr: str) -> list[dict]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if func:
                results = []
                for callee in db.functions.get_callees(func):
                    results.append({
                        "ea": hex(callee.start_ea),
                        "name": db.functions.get_name(callee),
                    })
                return results
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_callees_impl, ea)

    def _get_callees_impl(self, ea: int) -> list[dict]:
        import idautils
        import ida_funcs
        import ida_xref
        func = ida_funcs.get_func(ea)
        if not func:
            return []
        results = []
        seen = set()
        for item_ea in idautils.FuncItems(func.start_ea):
            for xref in idautils.XrefsFrom(item_ea):
                if xref.type in (ida_xref.fl_CN, ida_xref.fl_CF):
                    callee_ea = xref.to
                    if callee_ea not in seen:
                        seen.add(callee_ea)
                        results.append({
                            "ea": hex(callee_ea),
                            "name": ida_funcs.get_func_name(callee_ea) or "",
                        })
        return results

    # ---- String Methods ----

    def _get_strings(self) -> list[dict]:
        # Use cached data (collected on main thread) if available
        cached = self.server_state.get("cache", {}).get("strings")
        if cached is not None:
            return cached
        db = self._get_db()
        if db:
            results = []
            for s in db.strings:
                results.append({
                    "address": hex(s.address),
                    "value": str(s),
                    "length": len(str(s)),
                })
            return results
        if not self._check_db_ready():
            return self._loading_response()
        # Fall back to main-thread request queue for idapro sessions
        return _run_on_main_thread(self._get_strings_impl)

    def _get_strings_impl(self) -> list[dict]:
        import idautils
        results = []
        for s in idautils.Strings():
            results.append({
                "address": hex(s.ea),
                "value": str(s),
                "length": len(str(s)),
            })
        return results

    def _get_strings_in_range(self, start: str, end: str) -> list[dict]:
        start_ea = int(start, 16) if start.startswith("0x") else int(start)
        end_ea = int(end, 16) if end.startswith("0x") else int(end)
        db = self._get_db()
        if db:
            results = []
            for s in db.strings.get_between(start_ea, end_ea):
                results.append({
                    "address": hex(s.address),
                    "value": str(s),
                })
            return results
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_strings_in_range_impl, start_ea, end_ea)

    def _get_strings_in_range_impl(self, start_ea: int, end_ea: int) -> list[dict]:
        import idautils
        results = []
        for s in idautils.Strings():
            if s.ea >= start_ea and s.ea < end_ea:
                results.append({
                    "address": hex(s.ea),
                    "value": str(s),
                })
        return results

    # ---- Name Methods ----

    def _get_name(self, addr: str) -> Optional[str]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            return db.names.get_at(ea)
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_name_impl, ea)

    def _get_name_impl(self, ea: int) -> Optional[str]:
        import ida_name
        return ida_name.get_name(ea)

    def _set_name(self, addr: str, name: str) -> dict:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            db.names.set_name(ea, name)
            return {"ok": True}
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._set_name_impl, ea, name)

    def _set_name_impl(self, ea: int, name: str) -> dict:
        import ida_name
        ida_name.set_name(ea, name)
        return {"ok": True}

    def _delete_name(self, addr: str) -> dict:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            db.names.delete(ea)
            return {"ok": True}
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._delete_name_impl, ea)

    def _delete_name_impl(self, ea: int) -> dict:
        import ida_name
        ida_name.del_name(ea)
        return {"ok": True}

    # ---- Comment Methods ----

    def _get_comment(self, addr: str) -> Optional[str]:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            info = db.comments.get_at(ea)
            if info:
                return info.comment
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_comment_impl, ea)

    def _get_comment_impl(self, ea: int) -> Optional[str]:
        import ida_bytes
        return ida_bytes.get_cmt(ea, False)

    def _set_comment(self, addr: str, comment: str) -> dict:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            db.comments.set_at(ea, comment)
            return {"ok": True}
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._set_comment_impl, ea, comment)

    def _set_comment_impl(self, ea: int, comment: str) -> dict:
        import ida_bytes
        ida_bytes.set_cmt(ea, comment, False)
        return {"ok": True}

    def _delete_comment(self, addr: str) -> dict:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            db.comments.delete_at(ea)
            return {"ok": True}
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._delete_comment_impl, ea)

    def _delete_comment_impl(self, ea: int) -> dict:
        import ida_bytes
        ida_bytes.set_cmt(ea, "", False)
        return {"ok": True}

    # ---- Entry Point Methods ----

    def _get_entry_points(self) -> list[dict]:
        # Use cached data (collected on main thread) if available
        cached = self.server_state.get("cache", {}).get("entry_points")
        if cached is not None:
            return cached
        db = self._get_db()
        if db:
            results = []
            for ordinal in db.entries.get_ordinals():
                entry = db.entries.get_by_ordinal(ordinal)
                if entry:
                    results.append({
                        "ordinal": ordinal,
                        "address": hex(entry.address),
                        "name": entry.name,
                    })
            return results
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_entry_points_impl)

    def _get_entry_points_impl(self) -> list[dict]:
        import ida_entry
        results = []
        for i in range(ida_entry.get_entry_qty()):
            ordinal = ida_entry.get_entry_ordinal(i)
            ea = ida_entry.get_entry(ordinal)
            name = ida_entry.get_entry_name(ordinal) or ""
            results.append({
                "ordinal": ordinal,
                "address": hex(ea),
                "name": name,
            })
        return results

    # ---- Type Methods ----

    def _get_types(self) -> list[dict]:
        db = self._get_db()
        if db:
            results = []
            for tinfo in db.types.get_all():
                details = db.types.get_details(tinfo)
                results.append({
                    "name": details.name,
                    "size": details.size,
                    "kind": str(details.kind) if hasattr(details, "kind") else "",
                })
            return results
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_types_impl)

    def _get_types_impl(self) -> list[dict]:
        import ida_typeinf
        results = []
        til = ida_typeinf.get_idati()
        limit = ida_typeinf.get_ordinal_limit(til)
        for ordinal in range(1, limit + 1):
            tinfo = ida_typeinf.tinfo_t()
            if tinfo.get_numbered_type(til, ordinal):
                results.append({
                    "name": tinfo.get_type_name() or "",
                    "size": tinfo.get_size(),
                    "kind": str(tinfo.get_realtype()),
                })
        return results

    def _get_type_by_name(self, name: str) -> Optional[dict]:
        db = self._get_db()
        if db:
            tinfo = db.types.get_by_name(name)
            if tinfo:
                details = db.types.get_details(tinfo)
                return {
                    "name": details.name,
                    "size": details.size,
                    "declaration": details.declaration if hasattr(details, "declaration") else "",
                }
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._get_type_by_name_impl, name)

    def _get_type_by_name_impl(self, name: str) -> Optional[dict]:
        import ida_typeinf
        tinfo = ida_typeinf.tinfo_t()
        til = ida_typeinf.get_idati()
        if tinfo.get_named_type(til, name):
            return {
                "name": name,
                "size": tinfo.get_size(),
                "declaration": str(tinfo),
            }
        return None

    def _declare_type(self, declaration: str) -> dict:
        db = self._get_db()
        if db:
            lib = db.types.get_idtil()
            errors = db.types.parse_declarations(lib, declaration)
            return {"ok": True, "errors": errors or []}
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._declare_type_impl, declaration)

    def _declare_type_impl(self, declaration: str) -> dict:
        import ida_typeinf
        til = ida_typeinf.get_idati()
        errors = ida_typeinf.parse_decls(til, declaration, None, 1)
        return {"ok": True, "errors": [str(e) for e in errors] if errors else []}

    def _apply_type(self, addr: str, type_name: str) -> dict:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        db = self._get_db()
        if db:
            tinfo = db.types.get_by_name(type_name)
            if tinfo:
                db.types.apply_at(tinfo, ea)
                return {"ok": True}
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._apply_type_impl, ea, type_name)

    def _apply_type_impl(self, ea: int, type_name: str) -> dict:
        import ida_typeinf
        tinfo = ida_typeinf.tinfo_t()
        til = ida_typeinf.get_idati()
        if tinfo.get_named_type(til, type_name):
            ida_typeinf.apply_tinfo(ea, tinfo, 0)
            return {"ok": True}
        return {"ok": False, "error": "Type not found"}

    # ---- Import Methods ----

    def _get_imports(self) -> list[dict]:
        # Use cached data if available
        cached = self.server_state.get("cache", {}).get("imports")
        if cached is not None:
            return cached
        db = self._get_db()
        if db:
            results = []
            for imp in db.imports:
                results.append({
                    "address": hex(imp.address) if hasattr(imp, "address") else "",
                    "name": str(imp),
                })
            return results
        if not self._check_db_ready():
            return self._loading_response()
        # Fall back to main-thread request queue for idapro sessions
        return _run_on_main_thread(self._get_imports_impl)

    def _get_imports_impl(self) -> list[dict]:
        import ida_nalt
        results = []
        nimps = ida_nalt.get_import_module_qty()
        for i in range(nimps):
            module_name = ida_nalt.get_import_module_name(i) or ""
            collected = []
            def imp_cb(ea, name, ordinal):
                collected.append({
                    "address": hex(ea) if ea != 0xFFFFFFFFFFFFFFFF else "",
                    "name": name or "",
                    "ordinal": ordinal,
                    "module": module_name,
                })
                return True
            ida_nalt.enum_import_names(i, imp_cb)
            results.extend(collected)
        return results

    # ---- Head Methods ----

    def _get_heads(self, start: str = "", end: str = "") -> list[dict]:
        db = self._get_db()
        if db:
            results = []
            heads = db.heads.get_between(
                int(start, 16) if start else 0,
                int(end, 16) if end else 0xFFFFFFFF,
            ) if start and end else db.heads
            for ea in heads:
                results.append({
                    "ea": hex(ea),
                    "is_code": db.heads.is_code(ea),
                    "is_data": db.heads.is_data(ea),
                    "is_unknown": db.heads.is_unknown(ea),
                })
            return results[:100]  # Limit to 100
        if not self._check_db_ready():
            return self._loading_response()
        start_ea = int(start, 16) if start else 0
        end_ea = int(end, 16) if end else 0xFFFFFFFF
        return _run_on_main_thread(self._get_heads_impl, start_ea, end_ea)

    def _get_heads_impl(self, start_ea: int, end_ea: int) -> list[dict]:
        import idautils
        import ida_bytes
        results = []
        for ea in idautils.Heads(start_ea, end_ea):
            results.append({
                "ea": hex(ea),
                "is_code": ida_bytes.is_code(ida_bytes.get_flags(ea)),
                "is_data": ida_bytes.is_data(ida_bytes.get_flags(ea)),
                "is_unknown": not ida_bytes.is_code(ida_bytes.get_flags(ea)) and not ida_bytes.is_data(ida_bytes.get_flags(ea)),
            })
            if len(results) >= 100:
                break
        return results

    # ---- Search Methods ----

    def _find_bytes(self, pattern: str) -> list[str]:
        raw = bytes.fromhex(pattern.replace(" ", ""))
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._find_bytes_impl, raw)

    def _find_bytes_impl(self, raw: bytes) -> list[str]:
        import ida_bytes
        import ida_idaapi
        results = []
        ea = 0
        while True:
            ea = ida_bytes.find_bytes(raw, ea)
            if ea == ida_idaapi.BADADDR:
                break
            results.append(hex(ea))
            ea += 1
            if len(results) >= 100:
                break
        return results

    def _find_text(self, text: str, case_sensitive: bool = False) -> list[str]:
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._find_text_impl, text, case_sensitive)

    def _find_text_impl(self, text: str, case_sensitive: bool) -> list[str]:
        import ida_search
        import ida_idaapi
        results = []
        ea = 0
        while True:
            ea = ida_search.find_text(ea, 0, 0, text, 0 if case_sensitive else 1)
            if ea == ida_idaapi.BADADDR:
                break
            results.append(hex(ea))
            ea += 1
            if len(results) >= 100:
                break
        return results

    def _find_immediate(self, value: int) -> list[str]:
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._find_immediate_impl, int(value))

    def _find_immediate_impl(self, value: int) -> list[str]:
        import ida_search
        import ida_idaapi
        results = []
        ea = 0
        while True:
            ea = ida_search.find_imm(ea, ida_search.SEARCH_UP | ida_search.SEARCH_DOWN, value)
            if ea == ida_idaapi.BADADDR:
                break
            results.append(hex(ea))
            ea += 1
            if len(results) >= 100:
                break
        return results

    def _find_regex(self, pattern: str) -> list[str]:
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._find_regex_impl, pattern)

    def _find_regex_impl(self, pattern: str) -> list[str]:
        import idautils
        import re
        compiled = re.compile(pattern, re.IGNORECASE)
        results = []
        for s in idautils.Strings():
            if compiled.search(str(s)):
                results.append(hex(s.ea))
            if len(results) >= 50:
                break
        return results

    # ---- Analysis Methods ----

    def _analyze_function(self, addr: str) -> dict:
        ea = int(addr, 16) if addr.startswith("0x") else int(addr)
        if not self._check_db_ready():
            return self._loading_response()
        # auto_wait is safe here — DB is ready so it returns immediately
        _run_on_main_thread(self._analyze_function_wait)

        db = self._get_db()
        if db:
            func = db.functions.get_at(ea)
            if not func:
                return {"error": f"No function at {addr}"}

            return {
                "addr": addr,
                "name": db.functions.get_name(func),
                "signature": db.functions.get_signature(func),
                "bounds": {
                    "start_ea": hex(func.start_ea),
                    "end_ea": hex(func.end_ea),
                    "size": func.end_ea - func.start_ea,
                },
                "flags": [f.name for f in db.functions.get_flags(func)],
                "callers": [
                    {"ea": hex(c.start_ea), "name": db.functions.get_name(c)}
                    for c in db.functions.get_callers(func)
                ][:10],
                "callees": [
                    {"ea": hex(c.start_ea), "name": db.functions.get_name(c)}
                    for c in db.functions.get_callees(func)
                ][:10],
                "pseudocode": db.functions.get_pseudocode(func),
            }

        # Fallback: run on main thread
        return _run_on_main_thread(self._analyze_function_impl, ea, addr)

    def _analyze_function_impl(self, ea: int, addr: str) -> dict:
        import ida_funcs
        import ida_hexrays
        import ida_lines
        func = ida_funcs.get_func(ea)
        if not func:
            return {"error": f"No function at {addr}"}

        result = {
            "addr": addr,
            "name": ida_funcs.get_func_name(ea),
            "bounds": {
                "start_ea": hex(func.start_ea),
                "end_ea": hex(func.end_ea),
                "size": func.end_ea - func.start_ea,
            },
            "flags": hex(func.flags),
        }

        if ida_hexrays.init_hexrays_plugin():
            try:
                cfunc = ida_hexrays.decompile(ea)
                if cfunc:
                    lines = []
                    for line in cfunc.get_pseudocode():
                        text = ida_lines.tag_remove(line.line) if hasattr(line, 'line') else str(line)
                        lines.append(text)
                    result["pseudocode"] = lines
            except Exception:
                pass

        return result

    def _analyze_function_wait(self) -> None:
        import ida_auto
        ida_auto.auto_wait()

    def _survey_binary(self) -> dict:
        if not self._check_db_ready():
            return self._loading_response()
        # auto_wait is safe here — DB is ready so it returns immediately
        _run_on_main_thread(self._survey_binary_wait)

        metadata = self._get_metadata()
        segments = self._get_segments()
        functions = self._list_functions(0, 20)
        strings = self._get_strings()[:20]
        imports = self._get_imports()[:20]
        entry_points = self._get_entry_points()

        return {
            "metadata": metadata,
            "segments": segments,
            "functions": {
                "count": self._get_function_count(),
                "sample": functions,
            },
            "strings": {
                "count": len(strings),
                "sample": strings[:10],
            },
            "imports": {
                "count": len(imports),
                "sample": imports[:10],
            },
            "entry_points": entry_points,
        }

    def _survey_binary_wait(self) -> None:
        import ida_auto
        ida_auto.auto_wait()

    def _wait_auto_analysis(self) -> dict:
        if not self._check_db_ready():
            return self._loading_response()
        return _run_on_main_thread(self._wait_auto_analysis_impl)

    def _wait_auto_analysis_impl(self) -> dict:
        import ida_auto
        ida_auto.auto_wait()
        return {"ok": True}

    # ---- Python Execution ----

    def _py_eval(self, code: str) -> dict:
        # Must run on main thread — IDA C extensions can't be called from HTTP handler thread
        return _run_on_main_thread(self._py_eval_impl, code)

    def _py_eval_impl(self, code: str) -> dict:
        import io
        import sys
        stdout_capture = io.StringIO()
        stderr_capture = io.StringIO()
        old_stdout = sys.stdout
        old_stderr = sys.stderr
        sys.stdout = stdout_capture
        sys.stderr = stderr_capture

        try:
            # Use exec() for multi-line code (imports, assignments, etc.)
            # The code should set a 'result' variable to return a value
            # Use a single dict for both globals and locals so that imports
            # are visible inside class methods (which look in globals, not locals)
            exec_ns = {"__builtins__": __builtins__}
            exec(code, exec_ns)
            result = exec_ns.get("result", None)
            return {
                "result": str(result) if result is not None else None,
                "stdout": stdout_capture.getvalue(),
                "stderr": stderr_capture.getvalue(),
            }
        except Exception as e:
            return {
                "result": None,
                "stdout": stdout_capture.getvalue(),
                "stderr": stderr_capture.getvalue() + str(e),
                "error": str(e),
            }
        finally:
            sys.stdout = old_stdout
            sys.stderr = old_stderr

    def _py_exec_file(self, file_path: str) -> dict:
        import io
        import sys
        stdout_capture = io.StringIO()
        stderr_capture = io.StringIO()
        old_stdout = sys.stdout
        old_stderr = sys.stderr
        sys.stdout = stdout_capture
        sys.stderr = stderr_capture

        try:
            with open(file_path) as f:
                code = f.read()
            exec(code, {"__builtins__": __builtins__})
            return {
                "stdout": stdout_capture.getvalue(),
                "stderr": stderr_capture.getvalue(),
            }
        except Exception as e:
            return {
                "stdout": stdout_capture.getvalue(),
                "stderr": stderr_capture.getvalue() + str(e),
                "error": str(e),
            }
        finally:
            sys.stdout = old_stdout
            sys.stderr = old_stderr

    def log_message(self, format, *args):
        """Suppress HTTP server log messages."""
        pass


def run_server(host: str = "127.0.0.1", port: int = 0, binary_path: str = "",
               instance_id: str = "", run_auto_analysis: bool = True) -> None:
    """Run the idalib subprocess server.

    Uses idapro (IDA 9.3+ headless library) to open binaries without GUI.

    Args:
        host: Host to bind to
        port: Port to bind to (0 = auto-assign)
        binary_path: Path to the binary to analyze
        instance_id: Unique instance identifier
    """
    # Set up state
    IdalibRequestHandler.server_state["instance_id"] = instance_id
    IdalibRequestHandler.server_state["binary_path"] = binary_path

    # Start HTTP server in background thread so it can serve immediately
    server = HTTPServer((host, port), IdalibRequestHandler)
    actual_port = server.server_address[1]

    import threading
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    # Print port for parent process to read — do this BEFORE loading the binary
    print(f"IDALIB_SERVER_PORT={actual_port}", flush=True)
    print(f"IDALIB_INSTANCE_ID={instance_id}", flush=True)

    # Open binary on main thread (idapro needs main thread for C extensions)
    if binary_path:
        try:
            import idapro
            idapro.open_database(binary_path, run_auto_analysis=run_auto_analysis)
            # Collect metadata and populate cache FIRST, then mark db_ready
            # This prevents race conditions where HTTP handler reads db_ready=True
            # but cache is still empty
            import ida_nalt, ida_funcs, idc, idaapi, idautils, ida_segment, ida_bytes, ida_entry, ida_xref
            try:
                md = {
                    "path": ida_nalt.get_input_file_path(),
                    "architecture": idc.get_processor_name(),
                    "bitness": 64 if idaapi.inf_is_64bit() else (32 if idaapi.inf_is_32bit() else 16),
                    "function_count": len(list(idautils.Functions())),
                }
                IdalibRequestHandler.server_state["metadata"] = md
                # Cache functions
                funcs = []
                for ea in idautils.Functions():
                    func = ida_funcs.get_func(ea)
                    if func:
                        funcs.append({
                            "start_ea": hex(func.start_ea),
                            "end_ea": hex(func.end_ea),
                            "name": ida_funcs.get_func_name(ea),
                        })
                IdalibRequestHandler.server_state["cache"]["functions"] = funcs
                # Cache segments
                segs = []
                for n in range(ida_segment.get_segm_qty()):
                    seg = ida_segment.getnseg(n)
                    if seg:
                        segs.append({
                            "start_ea": hex(seg.start_ea),
                            "end_ea": hex(seg.end_ea),
                            "name": ida_segment.get_segm_name(seg),
                            "size": seg.end_ea - seg.start_ea,
                        })
                IdalibRequestHandler.server_state["cache"]["segments"] = segs
                # Cache strings
                strs = []
                for ea in idautils.Strings():
                    strs.append({
                        "address": hex(ea),
                        "value": str(ea),
                    })
                IdalibRequestHandler.server_state["cache"]["strings"] = strs
                # Cache entry points
                entries = []
                for i in range(ida_entry.get_entry_qty()):
                    ordinal = ida_entry.get_entry_ordinal(i)
                    ea = ida_entry.get_entry(ordinal)
                    name = ida_entry.get_entry_name(ordinal)
                    entries.append({
                        "ordinal": ordinal,
                        "address": hex(ea),
                        "name": name or "",
                    })
                IdalibRequestHandler.server_state["cache"]["entry_points"] = entries
                # Cache imports
                imports = []
                nimps = ida_nalt.get_import_module_qty()
                for i in range(nimps):
                    module_name = ida_nalt.get_import_module_name(i) or ""
                    collected = []
                    def imp_cb(ea, name, ordinal):
                        collected.append({
                            "address": hex(ea) if ea != 0xFFFFFFFFFFFFFFFF else "",
                            "name": name or "",
                            "ordinal": ordinal,
                            "module": module_name,
                        })
                        return True
                    ida_nalt.enum_import_names(i, imp_cb)
                    imports.extend(collected)
                IdalibRequestHandler.server_state["cache"]["imports"] = imports
            except Exception as e:
                print(f"IDALIB_CACHE_ERROR={e}", flush=True)
            # Mark db_ready AFTER cache is fully populated
            IdalibRequestHandler.server_state["db_ready"] = True
            print(f"IDALIB_OPENED={binary_path}", flush=True)
        except ImportError:
            import ida_loader
            ida_loader.load_and_run_plugin("idalib", 0)
            IdalibRequestHandler.server_state["db_ready"] = True
        except Exception as e:
            print(f"IDALIB_ERROR={e}", flush=True)

    # Main thread processing loop — process IDA requests from HTTP handler threads
    # This replaces server_thread.join() with an active processing loop
    import time
    try:
        while True:
            processed = _process_ida_queue()
            if processed:
                print(f"IDALIB_QUEUE_PROCESSED={processed}", flush=True)
            time.sleep(0.05)  # 50ms poll interval
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()


def main():
    """Entry point for idalib subprocess."""
    import argparse
    parser = argparse.ArgumentParser(description="IDA Pro idalib subprocess server")
    parser.add_argument("binary_path", nargs="?", help="Path to binary to analyze")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind to")
    parser.add_argument("--port", type=int, default=0, help="Port to bind to")
    parser.add_argument("--instance-id", default="", help="Instance identifier")
    parser.add_argument("--no-auto-analysis", action="store_true", help="Skip auto-analysis on open")
    args = parser.parse_args()

    run_server(
        host=args.host,
        port=args.port,
        binary_path=args.binary_path or "",
        instance_id=args.instance_id or "",
        run_auto_analysis=not args.no_auto_analysis,
    )


if __name__ == "__main__":
    main()
