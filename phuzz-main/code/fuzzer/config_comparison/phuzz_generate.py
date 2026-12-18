"""Generate PHUZZ old configs from one plugin ZIP with PHUZZ's own script (vendor/01-analyze-plugin.py)."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "vendor" / "01-analyze-plugin.py"
TIMEOUT_SECONDS = 300


class GenerationError(RuntimeError):
    pass


def _staging_dir(output_dir: Path) -> Path:
    return output_dir.with_name(f"{output_dir.name}.partial-{uuid.uuid4().hex[:8]}")


def generate(zip_path: Path, output_dir: Path, timeout: int = TIMEOUT_SECONDS) -> int:
    """Write fuzzer-config.<hook>.json files to output_dir and return how many; create it only on success.

    handlers.json maps each copied config's file name to its hook_func folder: the function PHUZZ took as the
    handler, with Windows-forbidden characters turned into "_" by the script.
    """
    zip_path, output_dir = Path(zip_path), Path(output_dir)
    # The script only works on plugins/<zip> in the current directory. Its nested output can pass Windows' 260
    # character path limit inside this repo, so it runs in the temp folder and the configs are copied flat.
    with tempfile.TemporaryDirectory(prefix="phz-", ignore_cleanup_errors=True) as directory:
        work = Path(directory)
        for name in ("plugins", "analysis", "configs"):
            (work / name).mkdir()
        try:
            shutil.copyfile(zip_path, work / "plugins" / zip_path.name)
            result = subprocess.run(
                [sys.executable, "-X", "utf8", str(SCRIPT), "-p", f"plugins/{zip_path.name}"],
                cwd=work, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=timeout,
                # The script iterates sets; a fixed seed makes one ZIP always give the same configs.
                env={**os.environ, "PYTHONHASHSEED": "0"},
            )
        except subprocess.TimeoutExpired as exc:
            raise GenerationError(f"no result after {timeout} seconds") from exc
        except OSError as exc:
            raise GenerationError(str(exc)) from exc
        if result.returncode != 0:
            lines = result.stderr.strip().splitlines()
            raise GenerationError(lines[-1] if lines else f"exit code {result.returncode}")

        configs = sorted((work / "configs").rglob("fuzzer-config.*.json"))
        # The prompt treats output_dir as a finished generation, so it only appears once every config is in it.
        partial = _staging_dir(output_dir)
        try:
            partial.mkdir(parents=True)
        except OSError as exc:  # not created here, so not ours to remove
            raise GenerationError(str(exc)) from exc
        try:
            handlers: dict[str, str] = {}
            for path in configs:
                target, copy = partial / path.name, 2
                while target.exists():  # same hook registered by another callback
                    target = partial / f"{path.stem}.{copy}.json"
                    copy += 1
                shutil.copyfile(path, target)
                handlers[target.name] = path.parent.name
            (partial / "handlers.json").write_text(json.dumps(handlers, indent=2, sort_keys=True), encoding="utf-8")
            partial.rename(output_dir)
        except OSError as exc:
            shutil.rmtree(partial, ignore_errors=True)
            raise GenerationError(str(exc)) from exc
    return len(configs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate PHUZZ old configs from one plugin ZIP")
    parser.add_argument("--zip", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new folder for the generated configs")
    args = parser.parse_args(argv)
    # stdout on purpose: Windows PowerShell can turn redirected native stderr into a terminating error.
    try:
        count = generate(args.zip, args.output)
    except GenerationError as exc:
        print(f"PHUZZ old config generation failed: {exc}")
        return 1
    print(f"PHUZZ old configs from {args.zip.name}: {count} configs in {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
