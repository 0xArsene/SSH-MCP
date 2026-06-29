"""MCP server managing persistent SSH sessions on Linux systems using Python PTY.

Provides five tools:
- ssh_connect: Establish a persistent SSH connection with password/key authentication
- ssh_send_command: Execute commands in the SSH session with boundary markers or expect regex
- ssh_read_output: Read any buffered output from the terminal without sending a command
- ssh_list_sessions: List all active SSH sessions
- ssh_close_session: Close and clean up an active SSH session
"""

from __future__ import annotations

import os
import sys
import pty
import select
import subprocess
import time
import uuid
import re
import threading
import struct
import fcntl
import termios
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from mcp.server.fastmcp import FastMCP

# Global Constants
MARKER_START = "__SSH_CMD_START_7f3a__"
MARKER_END = "__SSH_CMD_END_7f3a__"
DEFAULT_CMD_TIMEOUT = 10.0
DEFAULT_READ_TIMEOUT = 2.0
RECV_SIZE = 4096
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07|\x1b[=>]")

@dataclass
class SSHSession:
    session_id: str
    host: str
    username: str
    port: int
    label: str
    master_fd: int
    process: subprocess.Popen
    prompt_pattern: str = r"[\$#>]\s*$"
    status: str = "connected"
    connected_at: datetime = field(default_factory=lambda: datetime.now(tz=timezone.utc))
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def send(self, data: str) -> None:
        """Write string data directly to the PTY Master descriptor."""
        os.write(self.master_fd, data.encode())

    def recv(self, timeout: float = DEFAULT_READ_TIMEOUT) -> str:
        """Read output from the PTY Master descriptor with a select timeout."""
        chunks: list[str] = []
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select([self.master_fd], [], [], min(remaining, 0.5))
            if not ready:
                if chunks:
                    break
                continue
            try:
                chunk = os.read(self.master_fd, RECV_SIZE)
            except OSError:
                break
            if not chunk:
                break
            chunks.append(chunk.decode(errors="replace"))
            time.sleep(0.02)  # Short pause to let buffer fill
        return "".join(chunks)

    def drain(self, timeout: float = 0.5) -> str:
        """Quickly read all pending output currently in the PTY buffer."""
        return self.recv(timeout=timeout)


def create_server() -> FastMCP:
    mcp = FastMCP(
        "linux-ssh-mcp",
        instructions=(
            "Manages persistent SSH connections using Unix PTY. "
            "Use ssh_connect to login, ssh_send_command to execute commands, "
            "ssh_write_input to send passwords/interactive inputs, "
            "and ssh_close_session to log out."
        )
    )

    sessions: dict[str, SSHSession] = {}

    def _cleanup():
        """Ensure all child processes are killed and file descriptors are closed on exit."""
        for session in list(sessions.values()):
            try:
                os.killpg(os.getpgid(session.process.pid), 9)
            except Exception:
                pass
            try:
                os.close(session.master_fd)
            except Exception:
                pass
        sessions.clear()

    import atexit
    atexit.register(_cleanup)

    def _handle_handshake(session: SSHSession, password: str, timeout: float = 15.0) -> tuple[bool, str]:
        """Manages SSH handshakes, including host key verification and auto-submitting passwords."""
        deadline = time.monotonic() + timeout
        buffer = ""
        password_sent = False

        while time.monotonic() < deadline:
            if session.process.poll() is not None:
                buffer += session.drain(timeout=0.5)
                return False, f"SSH process exited with code {session.process.returncode}. Output:\n{buffer}"

            ready, _, _ = select.select([session.master_fd], [], [], 0.5)
            if not ready:
                continue

            try:
                chunk = os.read(session.master_fd, RECV_SIZE).decode(errors="replace")
            except OSError as e:
                return False, f"Read error during SSH handshake: {e}"

            if not chunk:
                continue

            buffer += chunk

            # Case 1: Host key verification
            if "Are you sure you want to continue connecting" in buffer:
                buffer = ""
                session.send("yes\n")
                time.sleep(0.5)
                continue

            # Case 2: Password prompt
            if re.search(r"[Pp]assword:", buffer):
                if password_sent:
                    return False, "Authentication failed (incorrect password)."
                if not password:
                    # No password provided; return so the Agent can manually submit it.
                    return True, "Authentication prompt reached. Please send your password using ssh_send_command."
                buffer = ""
                session.send(f"{password}\n")
                password_sent = True
                time.sleep(0.5)
                continue

            # Case 3: Connection refused / permission denied
            if "Permission denied" in buffer or "Connection refused" in buffer or "Connection timed out" in buffer:
                return False, f"Authentication/Connection failed: {buffer.strip()}"

            # Case 4: Shell prompt reached or welcome banner
            # Let's send a newline and check if we are in an active shell by testing a command.
            if password_sent or not password:
                session.send("\necho __SSH_LOGIN_OK__\n")
                time.sleep(0.5)
                probe_output = session.drain(timeout=1.5)
                if "__SSH_LOGIN_OK__" in probe_output:
                    return True, "Login successful."

        return False, f"SSH handshake timed out. Output received so far:\n{buffer}"

    @mcp.tool()
    def ssh_connect(
        host: str,
        username: str,
        port: int = 22,
        password: str = "",
        key_path: str = "",
        label: str = "",
    ) -> str:
        """Establish a persistent SSH connection to a Linux host.

        Spawns a background SSH process wrapped in a PTY. Automatically handles
        host key confirmation and password submission if provided.

        Args:
            host: Target Linux hostname or IP address.
            username: SSH username.
            port: Target SSH port (default 22).
            password: SSH password (optional, if key is not used).
            key_path: Absolute path to the private key file on the host (optional).
            label: Optional user-friendly description for this session.
        """
        if sys.platform == "win32":
            return "ERROR: Python PTY-based SSH MCP is only supported on Linux/Unix systems."

        session_id = str(uuid.uuid4())[:8]
        session_label = label or f"{username}@{host}:{port}"

        # Build SSH CLI command
        ssh_cmd = [
            "ssh",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-p", str(port),
        ]
        if key_path:
            ssh_cmd.extend(["-i", key_path])
        ssh_cmd.append(f"{username}@{host}")

        try:
            # Create a Pseudo-Terminal pair
            master_fd, slave_fd = pty.openpty()
            
            # Adjust terminal size
            fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 200, 0, 0))

            def _preexec():
                os.setsid()
                try:
                    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
                except Exception:
                    pass

            # Spawn SSH process
            proc = subprocess.Popen(
                ssh_cmd,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                preexec_fn=_preexec,  # setsid + acquire controlling tty so ssh prompts for password on TTY
                close_fds=True,
            )
            os.close(slave_fd)  # Close slave in parent
        except Exception as e:
            return f"ERROR: Failed to spawn SSH process: {e}"

        session = SSHSession(
            session_id=session_id,
            host=host,
            username=username,
            port=port,
            label=session_label,
            master_fd=master_fd,
            process=proc,
        )

        # Handle SSH authentication & banner handshake
        success, msg = _handle_handshake(session, password)
        if not success:
            try:
                os.close(master_fd)
                proc.kill()
            except Exception:
                pass
            return f"ERROR: Connection handshake failed: {msg}"

        # Clean up output buffer and save session
        session.drain(timeout=0.5)
        sessions[session_id] = session

        return json.dumps({
            "session_id": session_id,
            "status": "connected",
            "host": host,
            "username": username,
            "port": port,
            "label": session_label,
            "message": f"Connected to {session_label}. Use ssh_send_command to execute shell commands."
        }, indent=2)

    @mcp.tool()
    def ssh_send_command(
        session_id: str,
        command: str,
        timeout: float = DEFAULT_CMD_TIMEOUT,
        expect: str = "",
        raw: bool = False,
    ) -> str:
        """Send a shell command or raw input to an active SSH session and get the output.

        Args:
            session_id: The ID of the session.
            command: The shell command to execute or raw input to send.
            timeout: Maximum time to wait for output (default 10s).
            expect: Optional regex pattern. If specified, the tool stops reading
                    when the output matches this pattern (useful for sudo password prompts).
            raw: If True, sends the command directly as raw input (without wrapping in
                 start/end markers). Set this to True when sending interactive inputs,
                 such as passwords or confirmation responses to running commands.
        """
        if session_id not in sessions:
            return f"ERROR: Session '{session_id}' not found."

        session = sessions[session_id]
        if session.process.poll() is not None:
            session.status = "closed"
            return f"ERROR: Connection closed. SSH process exited with code {session.process.returncode}."

        with session._lock:
            # Drain any residual background output before starting
            session.drain(timeout=0.2)

            if expect or raw:
                # Direct command execution when expecting custom output (interactive prompt) or raw mode
                session.send(f"{command}\n")
                
                # Read until expect matches (if specified)
                chunks: list[str] = []
                deadline = time.monotonic() + timeout
                expect_re = re.compile(expect) if expect else None
                
                while time.monotonic() < deadline:
                    remaining = deadline - time.monotonic()
                    data = session.recv(timeout=min(remaining, 1.0))
                    if data:
                        chunks.append(data)
                        combined = "".join(chunks)
                        if expect_re and expect_re.search(combined):
                            break
                    elif chunks:
                        break
                return "".join(chunks).strip()
            else:
                # Wrap command in start/end markers to ensure safe, complete, and prompt-independent parsing
                wrapped_cmd = f"echo {MARKER_START}; {command}; echo {MARKER_END}\n"
                session.send(wrapped_cmd)

                chunks: list[str] = []
                deadline = time.monotonic() + timeout

                while time.monotonic() < deadline:
                    remaining = deadline - time.monotonic()
                    data = session.recv(timeout=min(remaining, 1.0))
                    if data:
                        chunks.append(data)
                        combined = "".join(chunks)
                        if f"\n{MARKER_END}" in combined or combined.endswith(MARKER_END) or MARKER_END in combined:
                            break
                    elif chunks:
                        time.sleep(0.05)

                combined = "".join(chunks)
                # Strip ANSI escape sequences (zsh prompt highlighting, bracketed-paste, etc.)
                # so marker parsing is not fooled by color codes inserted into echoed commands.
                combined = _ANSI_ESCAPE_RE.sub("", combined)

                # The PTY echoes the typed command back on its own line, so MARKER_START and
                # MARKER_END both appear there too. The *real* command output sits between the
                # marker that begins its own line (after a newline) and the following MARKER_END.
                start_idx = combined.find(f"\n{MARKER_START}")
                if start_idx != -1:
                    start_idx += 1 + len(MARKER_START)
                else:
                    # Fallback: last occurrence of MARKER_START (output line, which comes
                    # after the echoed command line).
                    start_idx = combined.rfind(MARKER_START)
                    if start_idx != -1:
                        start_idx += len(MARKER_START)

                end_idx = combined.find(f"\n{MARKER_END}", start_idx)
                if end_idx == -1:
                    end_idx = combined.find(MARKER_END, start_idx)

                if start_idx != -1 and end_idx != -1:
                    return combined[start_idx:end_idx].strip()
                elif start_idx != -1:
                    return combined[start_idx:].strip() + "\n[Warning: Read timeout. Command output may be incomplete]"

                return combined.strip()

    @mcp.tool()
    def ssh_write_input(
        session_id: str,
        text: str,
        timeout: float = DEFAULT_READ_TIMEOUT,
        expect: str = "",
    ) -> str:
        """Send raw input (such as a password, confirmation, or interactive command response)
        directly to the active SSH session without command wrapping or echoing.

        Use this when a command (like 'sudo', 'read', or an interactive script) is currently
        running and waiting for user input.

        Args:
            session_id: The ID of the session.
            text: The raw text/input to send. A newline is automatically appended if not present.
            timeout: Maximum time to wait for subsequent output (default 2s).
            expect: Optional regex pattern. If specified, stops reading early when the output matches.
        """
        if session_id not in sessions:
            return f"ERROR: Session '{session_id}' not found."

        session = sessions[session_id]
        if session.process.poll() is not None:
            session.status = "closed"
            return f"ERROR: Connection closed. SSH process exited with code {session.process.returncode}."

        # Append newline if not present
        if not text.endswith("\n"):
            text += "\n"

        with session._lock:
            # Drain any residual background output before starting
            session.drain(timeout=0.1)

            session.send(text)

            if expect:
                chunks: list[str] = []
                deadline = time.monotonic() + timeout
                expect_re = re.compile(expect)
                
                while time.monotonic() < deadline:
                    remaining = deadline - time.monotonic()
                    data = session.recv(timeout=min(remaining, 0.5))
                    if data:
                        chunks.append(data)
                        combined = "".join(chunks)
                        if expect_re.search(combined):
                            break
                    elif chunks:
                        break
                return "".join(chunks).strip()
            else:
                return session.recv(timeout=timeout).strip()

    @mcp.tool()
    def ssh_read_output(session_id: str, timeout: float = DEFAULT_READ_TIMEOUT) -> str:
        """Read any pending buffered stdout/stderr from the active SSH session.

        Use this to check for banners or to read output after sending a command
        that timed out.

        Args:
            session_id: The ID of the session.
            timeout: Maximum seconds to read (default 2s).
        """
        if session_id not in sessions:
            return f"ERROR: Session '{session_id}' not found."

        session = sessions[session_id]
        with session._lock:
            output = session.recv(timeout=timeout)
            return output if output else "[no output available]"

    @mcp.tool()
    def ssh_list_sessions() -> str:
        """List all active SSH sessions managed by this server."""
        active_sessions = []
        for sid, s in sessions.items():
            if s.process.poll() is not None:
                s.status = "closed"
            active_sessions.append({
                "session_id": sid,
                "host": s.host,
                "username": s.username,
                "port": s.port,
                "label": s.label,
                "status": s.status,
                "connected_at": s.connected_at.isoformat(),
            })

        if not active_sessions:
            return "No active SSH sessions."
        return json.dumps(active_sessions, indent=2)

    @mcp.tool()
    def ssh_close_session(session_id: str) -> str:
        """Close an active SSH session and terminate its process.

        Args:
            session_id: The ID of the session to close.
        """
        if session_id not in sessions:
            return f"ERROR: Session '{session_id}' not found."

        session = sessions.pop(session_id)
        try:
            pgid = os.getpgid(session.process.pid)
            os.killpg(pgid, 9)
        except Exception:
            try:
                session.process.kill()
            except Exception:
                pass
        try:
            os.close(session.master_fd)
        except Exception:
            pass

        session.status = "closed"
        return f"Session '{session_id}' ({session.label}) has been successfully closed."

    return mcp

def main():
    server = create_server()
    server.run()

if __name__ == "__main__":
    main()
