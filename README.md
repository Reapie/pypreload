# ldpyload

`ldpyload` generates an `LD_PRELOAD` shared object from Python hook declarations.
The generated `.so` exports ABI-storage wrappers, passes intercepted arguments
into Python, and lets the Python hook decide whether to call the real function
or return a replacement value.

See [docs/architecture.md](docs/architecture.md) for the code-flow diagram.

## Demo

```bash
cc -Wall -Wextra -O2 -o examples/main.elf examples/main.c
python3 examples/hooks.py -- ./examples/main.elf
```

The hook script builds a local preload library such as `hooks.so`, sets
`LD_PRELOAD`, and immediately runs the target command.

Expected output:

```text
python hook puts: Hello World!
Hello from Python!
```

## Hook API

```python
from ldpyload import HookAction, hook, main
from ldpyload.types import cstring, i32


@hook(symbol="puts", ret=i32, args=[("s", cstring)])
def on_puts(ctx, s):
    print(f"{ctx.symbol}: {s}", flush=True)
    return HookAction.change_args("Hello from Python!")


if __name__ == "__main__":
    raise SystemExit(main())
```

Use `HookAction.change_args(...)` to continue to the original function with
replacement parameters. Use `HookAction.return_value(value)` to skip the
original function and return a static value. Replacement actions can also set
`errno`, for example `HookAction.return_value(-1, errno=1)`.

The lower-level forms are also available:

```python
return HookAction.call_real(args=("changed string",))
return HookAction.replace(0)
```

## ABI Types

The core type system is ABI-oriented: `u8`, `u16`, `u32`, `u64`, `i8`, `i16`,
`i32`, `i64`, `ptr`, and `array(...)`. The generated wrapper captures
integer/pointer-class values as pointer-width ABI words, and Python receives
plain integers unless a syntax-sugar type such as `cstring` is used.

When exact Python-side typing is not useful, arguments can be declared as raw
`ptr` values. Python receives pointer-width integers and can decide how to
interpret them:

```python
from ldpyload.types import i32, ptr


@hook("puts", i32, [ptr])
def on_puts(ctx, raw_s):
    print(hex(raw_s), flush=True)
    return HookAction.return_value(0)
```

C-style declarations are still accepted as syntax sugar:

```python
"int"          -> i32
"long"         -> i64
"size_t"       -> u64
"void *"       -> ptr
"const char *" -> cstring
```

This model is intended for pointer-like and integer-like ABI values. Floats,
doubles, and structs passed by value need separate ABI support.

## Memory Helpers

Hook callbacks receive a `ctx` object with helpers for pointer arguments. In
the LD_PRELOAD backend, Python runs inside the target process, so these helpers
read and write the current process address space directly:

```python
from ldpyload import HookAction, hook
from ldpyload.types import i32, ptr


@hook("puts", i32, [ptr])
def on_puts(ctx, raw_s):
    original = ctx.read_cstring(raw_s)
    ctx.write_cstring(raw_s, "changed in memory")
    return HookAction.call_real()
```

Available helpers:

```python
ctx.read_bytes(address, size)              # -> bytes
ctx.write_bytes(address, data)             # bytes-like data
ctx.read_cstring(address, max_size=None)   # -> str
ctx.read_cstring(address, encoding=None)   # -> bytes
ctx.write_cstring(address, value)
```

These helpers assume the pointer is valid and writable when writing. Invalid
addresses can crash the target process.

## Commands

```bash
python3 examples/hooks.py -- ./examples/main.elf
python3 -m ldpyload.codegen examples/hooks.py -o hooks.so
```

## Ptrace Bypass Example

`examples/ptrace_self.c` calls `ptrace(PTRACE_TRACEME)` twice. The hook
intercepts both calls, returns success for the first call, then returns `-1`
with `EPERM` for later calls to match normal `PTRACE_TRACEME` behavior.
The hook intentionally declares all four `ptrace` arguments as raw `ptr`
values.

```bash
cc -Wall -Wextra -O2 -o examples/ptrace_self.elf examples/ptrace_self.c
python3 examples/ptrace_bypass.py -- ./examples/ptrace_self.elf
```

Expected output:

```text
intercepted ptrace(PTRACE_TRACEME) #1 -> success
first ptrace(PTRACE_TRACEME) succeeded
intercepted ptrace(PTRACE_TRACEME) #2 -> EPERM
second ptrace(PTRACE_TRACEME) failed with EPERM
ptrace behavior matched
```

The `array(...)` type is currently represented as a pointer-width address. It
is reserved for memory helper syntax such as byte reads/writes.
