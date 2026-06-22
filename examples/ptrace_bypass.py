import sys
from pathlib import Path
from errno import EPERM

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ldpyload import HookAction, hook, main
from ldpyload.types import i64, ptr


PTRACE_TRACEME = 0
ptrace_traceme_calls = 0


@hook(
    symbol="ptrace",
    ret=i64,
    args=[ptr, ptr, ptr, ptr],
)
def on_ptrace(ctx, request, pid, addr, data):
    global ptrace_traceme_calls

    if request == PTRACE_TRACEME:
        ptrace_traceme_calls += 1
        if ptrace_traceme_calls == 1:
            print("intercepted ptrace(PTRACE_TRACEME) #1 -> success", flush=True)
            return HookAction.return_value(0)

        print(f"intercepted ptrace(PTRACE_TRACEME) #{ptrace_traceme_calls} -> EPERM", flush=True)
        return HookAction.return_value(-1, errno=EPERM)

    return HookAction.call_real()


if __name__ == "__main__":
    raise SystemExit(main())
