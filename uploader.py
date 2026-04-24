import argparse
import base64
import gzip
import os
import re
import secrets
import shlex
import sys
import time
from pathlib import Path

from pwn import *

DEFAULT_CHUNK_SIZE = 0x200
DEFAULT_REMOTE_DIR = "/tmp"

__all__ = [
    "ShellCommandError",
    "make_terminal_reply",
    "run_cmd",
    "wait_for",
    "wait_for_shell",
    "prepare_shell",
    "upload_data",
    "upload",
    "execute",
    "execute_and_wait",
    "upload_and_run",
]


class ShellCommandError(RuntimeError):
    def __init__(self, cmd, status, output):
        self.cmd = cmd
        self.status = status
        self.output = output
        super().__init__(f"remote command failed with status {status}: {cmd}")


class _SilentProgress:
    def status(self, _message):
        return None

    def success(self, _message):
        return None

    def failure(self, _message):
        return None


def make_terminal_reply(row=1, col=1, extra=None):
    reply = {b"\x1b[6n": f"\x1b[{row};{col}R".encode()}
    if extra:
        for token, value in extra.items():
            reply[_to_bytes(token)] = _to_bytes(value)
    return reply


def _to_bytes(data):
    if isinstance(data, bytes):
        return data
    return str(data).encode()


def _shell_quote(data):
    return shlex.quote(str(data))


def _shell_force_quote(data):
    return "'" + str(data).replace("'", "'\"'\"'") + "'"


def _shell_concat_expr(data, step=8):
    text = str(data)
    if not text:
        return "''"
    return "".join(
        _shell_force_quote(text[i : i + step]) for i in range(0, len(text), step)
    )


def _parse_status(line):
    match = re.search(rb"(\d+)", line)
    if not match:
        raise RuntimeError(f"failed to parse command status from: {line!r}")
    return int(match.group(1))


def _parse_size(output):
    match = re.search(rb"(\d+)", output)
    if not match:
        raise RuntimeError(f"failed to parse remote size from: {output!r}")
    return int(match.group(1))


def _handle_terminal_reply(io, chunk, terminal_reply=None):
    if not chunk or terminal_reply is None:
        return chunk

    if callable(terminal_reply):
        handled = terminal_reply(io, chunk)
        return b"" if handled is None else handled

    for token, reply in terminal_reply.items():
        token_b = _to_bytes(token)
        reply_b = _to_bytes(reply)
        if token_b in chunk:
            count = chunk.count(token_b)
            for _ in range(count):
                io.send(reply_b)
            chunk = chunk.replace(token_b, b"")
    return chunk


def _strip_command_echo(output, sent):
    sent = _to_bytes(sent)
    for ending in (b"\r\r\n", b"\r\n", b"\n"):
        prefix = sent + ending
        if output.startswith(prefix):
            return output[len(prefix) :]
    return output


def _recv_marker(io, marker, timeout=10.0, want_status=False, terminal_reply=None):
    marker_b = _to_bytes(marker)
    if want_status:
        pattern = re.compile(re.escape(marker_b) + rb"(\d+)\r*\n")
    else:
        pattern = re.compile(re.escape(marker_b) + rb"\r*\n")

    deadline = time.time() + timeout
    buf = b""

    while True:
        found = pattern.search(buf)
        if found:
            tail = buf[found.end() :]
            if tail:
                io.unrecv(tail)
            output = buf[: found.start()]
            if want_status:
                return output, int(found.group(1))
            return output

        remaining = deadline - time.time()
        if remaining <= 0:
            raise TimeoutError(f"timed out waiting for marker {marker!r}")

        try:
            chunk = io.recv(timeout=min(1.0, remaining))
        except EOFError:
            found = pattern.search(buf)
            if found:
                tail = buf[found.end() :]
                if tail:
                    io.unrecv(tail)
                output = buf[: found.start()]
                if want_status:
                    return output, int(found.group(1))
                return output
            raise

        if not chunk:
            continue
        chunk = _handle_terminal_reply(io, chunk, terminal_reply=terminal_reply)
        if not chunk:
            continue
        buf += chunk


def run_cmd(io, cmd, timeout=10.0, check=True, strip_echo=True, terminal_reply=None):
    marker = f"__UPLOAD_DONE_{secrets.token_hex(8)}__"
    marker_expr = _shell_concat_expr(marker)
    wrapped = (
        f"( {{ {cmd}; }} ) 2>&1; "
        f"status=$?; "
        f"printf '\\n%s%s\\n' {marker_expr} \"$status\""
    )
    io.sendline(wrapped.encode())
    output, status = _recv_marker(
        io,
        marker,
        timeout=timeout,
        want_status=True,
        terminal_reply=terminal_reply,
    )
    if strip_echo:
        output = _strip_command_echo(output, wrapped)
    if check and status != 0:
        raise ShellCommandError(cmd, status, output)
    return output, status


def _run_prepare_cmd(io, cmd, timeout=10.0, check=True, strip_echo=True, terminal_reply=None):
    marker = f"__UPLOAD_PREP_{secrets.token_hex(8)}__"
    marker_expr = _shell_concat_expr(marker)
    wrapped = (
        f"{cmd}; "
        f"status=$?; "
        f"printf '\\n%s%s\\n' {marker_expr} \"$status\""
    )
    io.sendline(wrapped.encode())
    output, status = _recv_marker(
        io,
        marker,
        timeout=timeout,
        want_status=True,
        terminal_reply=terminal_reply,
    )
    if strip_echo:
        output = _strip_command_echo(output, wrapped)
    if check and status != 0:
        raise ShellCommandError(cmd, status, output)
    return output, status


def _disable_echo(io, timeout=10.0, strip_echo=True, terminal_reply=None):
    marker = f"__UPLOAD_NOECHO_{secrets.token_hex(8)}__"
    marker_expr = _shell_concat_expr(marker)
    wrapped = f"stty -echo; echo {marker_expr}"
    io.sendline(wrapped.encode())
    output = _recv_marker(
        io,
        marker,
        timeout=timeout,
        want_status=False,
        terminal_reply=terminal_reply,
    )
    if strip_echo:
        output = _strip_command_echo(output, wrapped)
    return output


def wait_for(io, token, timeout=30.0, terminal_reply=None):
    token_b = _to_bytes(token)
    deadline = time.time() + timeout
    buf = b""

    while token_b not in buf:
        remaining = deadline - time.time()
        if remaining <= 0:
            raise TimeoutError(f"timed out waiting for token {token!r}")
        chunk = io.recv(timeout=min(1.0, remaining))
        if not chunk:
            continue
        chunk = _handle_terminal_reply(io, chunk, terminal_reply=terminal_reply)
        if not chunk:
            continue
        buf += chunk
    return buf


def wait_for_shell(
    io,
    expect=None,
    timeout=30.0,
    interval=0.2,
    probe_cmd=None,
    probe_token=None,
    terminal_reply=None,
):
    if expect is not None:
        if callable(expect):
            expect(io)
        else:
            wait_for(io, expect, timeout=timeout, terminal_reply=terminal_reply)

    deadline = time.time() + timeout
    if probe_token is None:
        probe_token = f"__SHELL_READY_{secrets.token_hex(4)}__"
    if probe_cmd is None:
        probe_cmd = f"printf '%s\\n' {_shell_concat_expr(probe_token)}"
    probe_token_b = _to_bytes(probe_token)

    while time.time() < deadline:
        remaining = max(1.0, min(5.0, deadline - time.time()))
        try:
            output, _ = run_cmd(
                io,
                probe_cmd,
                timeout=remaining,
                check=True,
                terminal_reply=terminal_reply,
            )
            if probe_token_b in output:
                idx = output.rfind(probe_token_b)
                cleaned = output[:idx] + output[idx + len(probe_token_b) :]
                if cleaned.startswith(b"\r\n"):
                    cleaned = cleaned[2:]
                elif cleaned.startswith(b"\n"):
                    cleaned = cleaned[1:]
                if cleaned.endswith(b"\r\n"):
                    cleaned = cleaned[:-2]
                elif cleaned.endswith(b"\n"):
                    cleaned = cleaned[:-1]
                return cleaned
        except EOFError:
            raise
        except Exception:
            time.sleep(interval)

    raise TimeoutError("remote shell is not ready")


def prepare_shell(
    io,
    expect=None,
    timeout=30.0,
    interval=0.2,
    disable_echo=False,
    setup_cmds=None,
    probe_cmd=None,
    probe_token=None,
    terminal_reply=None,
):
    if expect is not None:
        if callable(expect):
            expect(io)
        else:
            wait_for(io, expect, timeout=timeout, terminal_reply=terminal_reply)

    cmds = []

    if setup_cmds:
        if isinstance(setup_cmds, (str, bytes)):
            cmds.append(setup_cmds.decode() if isinstance(setup_cmds, bytes) else setup_cmds)
        else:
            for cmd in setup_cmds:
                cmds.append(cmd.decode() if isinstance(cmd, bytes) else str(cmd))

    if disable_echo:
        _disable_echo(io, timeout=timeout, terminal_reply=terminal_reply)

    for cmd in cmds:
        _run_prepare_cmd(io, cmd, timeout=timeout, check=True, terminal_reply=terminal_reply)

    wait_for_shell(
        io,
        timeout=timeout,
        interval=interval,
        probe_cmd=probe_cmd,
        probe_token=probe_token,
        terminal_reply=terminal_reply,
    )

    return io


def _resolve_remote_command(io, candidates, name, timeout=5.0, terminal_reply=None):
    for invoke, probe in candidates:
        _, status = run_cmd(io, probe, timeout=timeout, check=False, terminal_reply=terminal_reply)
        if status == 0:
            return invoke
    raise RuntimeError(f"failed to find remote {name}")


def _resolve_remote_tools(io, use_gzip, base64_decoder=None, gzip_decoder=None, terminal_reply=None):
    if base64_decoder is None:
        base64_decoder = _resolve_remote_command(
            io,
            [
                ("base64 -d", "command -v base64 >/dev/null 2>&1"),
                ("openssl base64 -d -A", "command -v openssl >/dev/null 2>&1"),
            ],
            "base64 decoder",
            terminal_reply=terminal_reply,
        )

    if use_gzip and gzip_decoder is None:
        gzip_decoder = _resolve_remote_command(
            io,
            [
                ("gzip -d -c", "command -v gzip >/dev/null 2>&1"),
            ],
            "gzip decoder",
            terminal_reply=terminal_reply,
        )

    return base64_decoder, gzip_decoder


def _build_payload(raw, use_gzip):
    packed = gzip.compress(raw, compresslevel=9, mtime=0) if use_gzip else raw
    encoded = base64.b64encode(packed).decode()
    return encoded, len(raw), len(packed)


def _default_remote_path(local_path, remote_dir=DEFAULT_REMOTE_DIR):
    remote_dir = remote_dir.rstrip("/") or "/"
    return f"{remote_dir}/{Path(local_path).name}"


def _should_echo_progress(echo):
    if echo is not None:
        return bool(echo)

    stream = getattr(sys, "stderr", None)
    if stream is None:
        return True

    isatty = getattr(stream, "isatty", None)
    if not callable(isatty):
        return True

    try:
        return not isatty()
    except Exception:
        return True


def _echo_progress(echo, label, message, success=False, failure=False):
    if not echo:
        return

    text = f"upload {label}: {message}"
    if failure:
        log.failure(text)
    elif success:
        log.success(text)
    else:
        log.info(text)


def upload_data(
    io,
    data,
    remote_path,
    chunk_size=DEFAULT_CHUNK_SIZE,
    use_gzip=True,
    chmod=True,
    verify=True,
    cleanup=True,
    timeout=10.0,
    base64_decoder=None,
    gzip_decoder=None,
    terminal_reply=None,
    echo=None,
):
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")

    remote_path = str(remote_path)
    raw = bytes(data)
    payload, raw_size, packed_size = _build_payload(raw, use_gzip)
    base64_decoder, gzip_decoder = _resolve_remote_tools(
        io,
        use_gzip,
        base64_decoder=base64_decoder,
        gzip_decoder=gzip_decoder,
        terminal_reply=terminal_reply,
    )

    tag = secrets.token_hex(4)
    remote_encoded = f"{remote_path}.b64.{tag}"
    remote_tmp = f"{remote_path}.tmp.{tag}"
    remote_q = _shell_quote(remote_path)
    remote_encoded_q = _shell_quote(remote_encoded)
    remote_tmp_q = _shell_quote(remote_tmp)

    run_cmd(
        io,
        f"rm -f {remote_encoded_q} {remote_tmp_q} {remote_q}",
        timeout=timeout,
        check=False,
        terminal_reply=terminal_reply,
    )

    total_chunks = (len(payload) + chunk_size - 1) // chunk_size
    label = os.path.basename(remote_path) or remote_path
    echo = _should_echo_progress(echo)
    progress = _SilentProgress() if echo else log.progress(f"upload {label}")
    meta = f"raw={raw_size} packed={packed_size} b64={len(payload)} chunks={total_chunks}"
    progress.status(meta)
    _echo_progress(echo, label, meta)

    try:
        update_step = max(1, total_chunks // 20)
        for index in range(total_chunks):
            chunk = payload[index * chunk_size : (index + 1) * chunk_size]
            run_cmd(
                io,
                f"printf %s {_shell_quote(chunk)} >> {remote_encoded_q}",
                timeout=timeout,
                check=True,
                terminal_reply=terminal_reply,
            )
            if index == total_chunks - 1 or index % update_step == 0:
                chunk_msg = f"{index + 1}/{total_chunks} chunks"
                progress.status(chunk_msg)
                _echo_progress(echo, label, chunk_msg)

        decode_cmd = f"cat {remote_encoded_q} | {base64_decoder}"
        if gzip_decoder is not None:
            decode_cmd += f" | {gzip_decoder}"
        decode_cmd += f" > {remote_tmp_q}"
        progress.status("decode payload")
        _echo_progress(echo, label, "decode payload")
        run_cmd(io, decode_cmd, timeout=max(timeout, 30.0), check=True, terminal_reply=terminal_reply)

        if chmod:
            progress.status("chmod +x")
            _echo_progress(echo, label, "chmod +x")
            run_cmd(io, f"chmod +x {remote_tmp_q}", timeout=timeout, check=True, terminal_reply=terminal_reply)

        if verify:
            progress.status("verify size")
            _echo_progress(echo, label, "verify size")
            output, _ = run_cmd(io, f"wc -c < {remote_tmp_q}", timeout=timeout, terminal_reply=terminal_reply)
            remote_size = _parse_size(output)
            if remote_size != raw_size:
                raise RuntimeError(
                    f"size mismatch: local={raw_size}, remote={remote_size}"
                )

        progress.status("move into place")
        _echo_progress(echo, label, "move into place")
        run_cmd(io, f"mv {remote_tmp_q} {remote_q}", timeout=timeout, check=True, terminal_reply=terminal_reply)
        progress.success(f"{remote_path} uploaded")
        _echo_progress(echo, label, f"done -> {remote_path}", success=True)
        return remote_path
    except Exception as exc:
        progress.failure(str(exc))
        _echo_progress(echo, label, str(exc), failure=True)
        raise
    finally:
        if cleanup:
            run_cmd(
                io,
                f"rm -f {remote_encoded_q} {remote_tmp_q}",
                timeout=timeout,
                check=False,
                terminal_reply=terminal_reply,
            )


def upload(
    io,
    local_path,
    remote_path=None,
    remote_dir=DEFAULT_REMOTE_DIR,
    echo=None,
    **kwargs,
):
    local_path = Path(local_path)
    if remote_path is None:
        remote_path = _default_remote_path(local_path, remote_dir=remote_dir)
    return upload_data(io, local_path.read_bytes(), remote_path, echo=echo, **kwargs)


def execute(io, remote_path, argv=""):
    if isinstance(argv, (list, tuple)):
        argv = " ".join(_shell_quote(item) for item in argv)
    cmd = _shell_quote(remote_path)
    if argv:
        cmd = f"{cmd} {argv}"
    io.sendline(cmd.encode())


def execute_and_wait(
    io,
    remote_path,
    argv="",
    timeout=30.0,
    interval=0.2,
    expect=None,
    probe_cmd=None,
    probe_token=None,
    terminal_reply=None,
):
    execute(io, remote_path, argv=argv)
    return wait_for_shell(
        io,
        expect=expect,
        timeout=timeout,
        interval=interval,
        probe_cmd=probe_cmd,
        probe_token=probe_token,
        terminal_reply=terminal_reply,
    )


def upload_and_run(io, local_path, remote_path=None, argv="", interactive=False, echo=None, **kwargs):
    remote_path = upload(io, local_path, remote_path=remote_path, echo=echo, **kwargs)
    execute(io, remote_path, argv=argv)
    if interactive:
        io.interactive()
    return remote_path


def _build_parser():
    parser = argparse.ArgumentParser(
        description="Reusable shell uploader for pwn and kernel-pwn."
    )
    parser.add_argument("local_path", help="local file to upload")
    parser.add_argument("--host", required=True, help="remote host")
    parser.add_argument("--port", required=True, type=int, help="remote port")
    parser.add_argument("--ssl", action="store_true", help="use SSL")
    parser.add_argument(
        "--remote-path",
        help="remote output path, defaults to /tmp/<local file name>",
    )
    parser.add_argument(
        "--wait-for",
        help="wait for a banner or prompt before probing the shell",
    )
    parser.add_argument(
        "--disable-echo",
        action="store_true",
        help="run `stty -echo` before probing and uploading",
    )
    parser.add_argument(
        "--prepare-cmd",
        action="append",
        default=[],
        help="extra shell setup command to run before upload; may be passed multiple times",
    )
    parser.add_argument(
        "--shell-probe",
        help="custom command used to verify the shell is ready",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=DEFAULT_CHUNK_SIZE,
        help=f"base64 chunk size, default: {DEFAULT_CHUNK_SIZE}",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="command timeout in seconds",
    )
    parser.add_argument(
        "--no-gzip",
        action="store_true",
        help="disable local gzip before base64",
    )
    parser.add_argument(
        "--base64-decoder",
        help="override the remote base64 decoder command",
    )
    parser.add_argument(
        "--gzip-decoder",
        help="override the remote gzip decoder command",
    )
    parser.add_argument(
        "--no-chmod",
        action="store_true",
        help="skip chmod +x on the uploaded file",
    )
    parser.add_argument(
        "--no-verify",
        action="store_true",
        help="skip remote size verification",
    )
    parser.add_argument(
        "--keep-temp",
        action="store_true",
        help="keep remote temporary files",
    )
    parser.add_argument(
        "--run",
        action="store_true",
        help="run the uploaded file after upload",
    )
    parser.add_argument(
        "--argv",
        default="",
        help="raw argument string appended after the remote path",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="drop into interactive mode after upload or run",
    )
    parser.add_argument(
        "--log-level",
        default="info",
        choices=["debug", "info", "warning", "error"],
        help="pwntools log level",
    )
    return parser


def main():
    parser = _build_parser()
    args = parser.parse_args()

    context.log_level = args.log_level
    io = remote(args.host, args.port, ssl=args.ssl)

    prepare_shell(
        io,
        expect=args.wait_for,
        timeout=max(args.timeout, 30.0),
        disable_echo=args.disable_echo,
        setup_cmds=args.prepare_cmd,
        probe_cmd=args.shell_probe,
    )

    remote_path = upload(
        io,
        args.local_path,
        remote_path=args.remote_path,
        chunk_size=args.chunk_size,
        use_gzip=not args.no_gzip,
        chmod=not args.no_chmod,
        verify=not args.no_verify,
        cleanup=not args.keep_temp,
        timeout=args.timeout,
        base64_decoder=args.base64_decoder,
        gzip_decoder=args.gzip_decoder,
    )

    if args.run:
        execute(io, remote_path, argv=args.argv)

    if args.interactive:
        io.interactive()


if __name__ == "__main__":
    main()
