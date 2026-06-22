from __future__ import annotations

import argparse
import ctypes
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from .types import AbiType, array, coerce_type, cstring, i8, i16, i32, i64, ptr, u8, u16, u32, u64, void

TypeDecl = str | AbiType
ArgSpec = tuple[str, AbiType]
ArgDecl = TypeDecl | tuple[str, TypeDecl]


@dataclass(frozen=True)
class HookContext:
    """Context passed as the first argument to every Python hook."""

    symbol: str

    def read_bytes(self, address: int, size: int) -> bytes:
        """Read bytes from the current process address space."""

        address = _coerce_address(address)
        size = _coerce_size(size)
        if size == 0:
            return b""
        return ctypes.string_at(address, size)

    def write_bytes(self, address: int, data: bytes | bytearray | memoryview) -> None:
        """Write bytes into the current process address space."""

        address = _coerce_address(address)
        payload = bytes(data)
        if not payload:
            return
        ctypes.memmove(address, payload, len(payload))

    def read_cstring(self, address: int, max_size: int | None = None, encoding: str | None = "utf-8") -> str | bytes:
        """Read a NUL-terminated string from the current process address space."""

        address = _coerce_address(address)
        if max_size is None:
            raw = ctypes.string_at(address)
        else:
            raw = ctypes.string_at(address, _coerce_size(max_size)).split(b"\0", 1)[0]
        if encoding is None:
            return raw
        return raw.decode(encoding, errors="replace")

    def write_cstring(self, address: int, value: str | bytes, encoding: str = "utf-8") -> None:
        """Write a NUL-terminated string into the current process address space."""

        payload = value.encode(encoding) if isinstance(value, str) else bytes(value)
        self.write_bytes(address, payload + b"\0")


@dataclass(frozen=True)
class HookAction:
    """Decision returned by a Python hook."""

    should_call_real: bool
    replacement: Any = None
    args: tuple[Any, ...] | None = None
    errno: int | None = None

    @classmethod
    def call_real(cls, args: Iterable[Any] | None = None) -> "HookAction":
        return cls(True, None, tuple(args) if args is not None else None)

    @classmethod
    def change_args(cls, *args: Any) -> "HookAction":
        """Call the real function with replacement arguments."""

        return cls.call_real(args=args)

    @classmethod
    def replace(cls, value: Any = None, errno: int | None = None) -> "HookAction":
        return cls(False, value, None, errno)

    @classmethod
    def return_value(cls, value: Any = None, errno: int | None = None) -> "HookAction":
        """Skip the real function and return a static value."""

        return cls.replace(value, errno=errno)


@dataclass(frozen=True)
class HookSpec:
    symbol: str
    ret: AbiType
    args: tuple[ArgSpec, ...]
    callback: Callable[..., HookAction | None]


_HOOKS: dict[str, HookSpec] = {}


def hook(symbol: str, ret: TypeDecl, args: Iterable[ArgDecl]) -> Callable[[Callable[..., HookAction | None]], Callable[..., HookAction | None]]:
    """Register a Python function as an LD_PRELOAD hook."""

    normalized_args = tuple(
        (f"arg{index}", coerce_type(arg)) if isinstance(arg, (str, AbiType)) else (str(arg[0]), coerce_type(arg[1]))
        for index, arg in enumerate(args)
    )
    normalized_ret = coerce_type(ret)
    if not symbol:
        raise ValueError("hook symbol must not be empty")
    if symbol in _HOOKS:
        raise ValueError(f"hook for {symbol!r} is already registered")

    def decorator(fn: Callable[..., HookAction | None]) -> Callable[..., HookAction | None]:
        _HOOKS[symbol] = HookSpec(str(symbol), normalized_ret, normalized_args, fn)
        return fn

    return decorator


def get_hooks() -> tuple[HookSpec, ...]:
    return tuple(_HOOKS.values())


def clear_hooks() -> None:
    _HOOKS.clear()


def _coerce_address(address: int) -> int:
    value = int(address)
    if value <= 0:
        raise ValueError(f"address must be a non-null positive integer, got {address!r}")
    return value


def _coerce_size(size: int) -> int:
    value = int(size)
    if value < 0:
        raise ValueError(f"size must be non-negative, got {size!r}")
    return value


def _default_hook_file() -> Path:
    main_module = sys.modules.get("__main__")
    filename = getattr(main_module, "__file__", None)
    if not filename:
        raise RuntimeError("hook_file is required when ldpyload is not called from a Python script")
    return Path(filename).resolve()


def _default_output_path(hook_file: Path, output_dir: str | os.PathLike[str] | None = None) -> Path:
    hook_file = hook_file.resolve()
    root = Path(output_dir) if output_dir is not None else Path.cwd()
    return root / f"{hook_file.stem}.so"


def build(
    hook_file: str | os.PathLike[str] | None = None,
    *,
    output: str | os.PathLike[str] | None = None,
    output_dir: str | os.PathLike[str] | None = None,
    keep_c: bool = False,
) -> Path:
    """Build a preload shared object for a hook script."""

    from .codegen import build_shared_object

    resolved_hook_file = Path(hook_file).resolve() if hook_file is not None else _default_hook_file()
    resolved_output = Path(output).resolve() if output is not None else _default_output_path(resolved_hook_file, output_dir)
    return build_shared_object(resolved_hook_file, resolved_output, keep_c=keep_c)


def _preload_env(preload: Path, hook_file: Path, env: dict[str, str] | None = None) -> dict[str, str]:
    run_env = os.environ.copy() if env is None else env.copy()
    existing_preload = run_env.get("LD_PRELOAD")
    preload_value = str(preload)
    if existing_preload:
        preload_value = f"{preload_value}:{existing_preload}"
    run_env["LD_PRELOAD"] = preload_value
    run_env["LDPYLOAD_HOOKS"] = str(hook_file)
    return run_env


def run(
    command: Iterable[str],
    *,
    hook_file: str | os.PathLike[str] | None = None,
    output: str | os.PathLike[str] | None = None,
    output_dir: str | os.PathLike[str] | None = None,
    keep_c: bool = False,
    env: dict[str, str] | None = None,
    replace: bool = True,
    **subprocess_kwargs: Any,
) -> subprocess.CompletedProcess[str] | int:
    """Build the preload shared object and run a command with it loaded."""

    argv = [str(arg) for arg in command]
    if not argv:
        raise ValueError("command must contain at least one argument")

    resolved_hook_file = Path(hook_file).resolve() if hook_file is not None else _default_hook_file()
    preload = build(resolved_hook_file, output=output, output_dir=output_dir, keep_c=keep_c)
    run_env = _preload_env(preload, resolved_hook_file, env)

    if replace:
        if subprocess_kwargs:
            raise ValueError("subprocess options are only supported with replace=False")
        os.execvpe(argv[0], argv, run_env)
        raise RuntimeError("execvpe unexpectedly returned")

    return subprocess.run(argv, env=run_env, **subprocess_kwargs)


def main(argv: list[str] | None = None) -> int:
    """CLI helper for hook scripts."""

    parser = argparse.ArgumentParser(description="Build this hook script and run a target with LD_PRELOAD.")
    parser.add_argument("-o", "--output", type=Path, help="write the generated shared object to this path")
    parser.add_argument("--output-dir", type=Path, help="write the generated shared object in this directory")
    parser.add_argument("--keep-c", action="store_true", help="keep generated C next to the shared object")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="target command, usually after --")
    args = parser.parse_args(argv)

    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("target command is required; use: python3 hooks.py -- ./target")

    try:
        result = run(command, output=args.output, output_dir=args.output_dir, keep_c=args.keep_c, replace=True)
    except Exception as exc:
        print(f"ldpyload: {exc}", file=sys.stderr)
        return 1
    return int(result)


def _runtime_dispatch(symbol: str, args: tuple[Any, ...]) -> HookAction:
    try:
        spec = _HOOKS[symbol]
    except KeyError as exc:
        raise RuntimeError(f"no hook registered for {symbol!r}") from exc

    result = spec.callback(HookContext(symbol), *args)
    if result is None:
        return HookAction.call_real()
    if not isinstance(result, HookAction):
        raise TypeError(f"hook {symbol!r} returned {type(result).__name__}, expected HookAction or None")
    return result
