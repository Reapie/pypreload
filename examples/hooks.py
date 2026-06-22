import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ldpyload import HookAction, hook, main
from ldpyload.types import cstring, i32


@hook(symbol="puts", ret=i32, args=[("s", cstring)])
def on_puts(ctx, s):
    print(f"python hook {ctx.symbol}: {s}", flush=True)
    return HookAction.change_args("Hello from Python!")


if __name__ == "__main__":
    raise SystemExit(main())
