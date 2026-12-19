#!/usr/bin/env python3
"""Bounded source checks for the dogfood GC parser and prebuilt library ABI.

Run with Python 3, a C compiler and make. No Julia, dependency build or numerical
workload is run. Compiler-version inputs to make are controlled probe responses;
this does not certify a native GCC 7 build.
"""

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


def run(argv, **kwargs):
    result = subprocess.run(argv, text=True, capture_output=True, timeout=30, **kwargs)
    if result.returncode:
        raise RuntimeError((argv, result.returncode, result.stdout, result.stderr))
    return result.stdout


def check_gc(source, scratch, expect_old):
    text = (source / "src/gc.c").read_text()
    start = text.index('    const char *max_interval_mb = getenv("JULIA_KB_GC_MAX_INTERVAL_MB");')
    end = "\n    }\n"
    block = text[start:text.index(end, start) + len(end)]
    harness = r'''
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#undef SIZE_MAX
#define SIZE_MAX PROBE_SIZE_MAX
static const size_t default_collect_interval = 5600 * 1024 * sizeof(void *);
static size_t max_collect_interval;
static unsigned warnings;
#define jl_safe_printf(...) (++warnings)
static void init(void) {
''' + block + r'''
}
int main(void) {
    max_collect_interval = 123456789;
    init();
    printf("%u %zu\n", warnings, max_collect_interval);
}
'''
    cfile = scratch / "parser.c"
    cfile.write_text(harness)
    results = []
    for bits in (32, 64):
        binary = scratch / ("parser" + str(bits))
        run(shlex.split(os.environ.get("CC", "cc")) + ["-std=c99", "-Wall", "-Wextra",
            "-Werror", "-DPROBE_SIZE_MAX=" + str((1 << bits) - 1) + "ULL",
            str(cfile), "-o", str(binary)])
        limit = ((1 << bits) - 1) >> 21
        floor = 5600 * 1024 * (8 if os.sys.maxsize > 2**32 else 4)
        cases = [(None, False, 123456789), ("", False, 123456789),
                 ("1", False, floor), ("256", False, 256 << 20),
                 ("+1000", False, 1000 << 20), (" \t1000", False, 1000 << 20),
                 (str(limit), False, limit << 20)]
        invalid = ["0", "-0", "-1", "abc", " ", "+", "1000 ", "1.5",
                   str(limit + 1), "18446744073709551616", "\xff-1"]
        negatives = ["-18446744073709551615", "-18446744073701163008"]
        negatives += [prefix + value for prefix in (" ", "\t", "\n", "\r", "\v", "\f")
                      for value in negatives[:2]]
        cases += [(value, True, 123456789) for value in invalid + negatives]
        for value, warning, cap in cases:
            if expect_old and value in negatives:
                wrapped = 1 if value.lstrip().endswith("51615") else 8388608
                warning = wrapped > limit
                cap = 123456789 if warning else max(floor, wrapped << 20)
            env = dict(os.environ)
            env.pop("JULIA_KB_GC_MAX_INTERVAL_MB", None)
            if value is not None:
                env["JULIA_KB_GC_MAX_INTERVAL_MB"] = value
            observed = tuple(map(int, run([str(binary)], env=env).split()))
            assert observed == (int(warning), cap), (bits, value, observed, warning, cap)
            results.append({"size_max_bits": bits, "input": value,
                            "warning": bool(observed[0]), "cap_bytes": observed[1]})
    return results


def check_artifacts(source, scratch, expect_old):
    compiler = scratch / "cc-probe"
    compiler.write_text('''#!/bin/sh
case "$1" in
  -dumpfullversion|-dumpversion) printf '%s.5.0\\n' "$PROBE_GCC" ;;
  *) exec gcc "$@" ;;
esac
''')
    compiler.chmod(0o755)
    variables = ["FC_VERSION", "FC_OR_CC_VERSION", "LIBGFORTRAN_VERSION",
                 "OPENBLAS_BB_URL", "CSL_BB_URL", "LIBSUITESPARSE_BB_URL"]
    results = []
    for gcc in (7, 8):
        for fc in (str(gcc), ""):
            env = dict(os.environ, PROBE_GCC=str(gcc))
            env.pop("FC_OR_CC_VERSION", None)
            output = run(["make", "--no-print-directory", "-s", "-C", str(source / "deps"),
                          *["print-" + v for v in variables], "USEGCC=1",
                          "CC=" + str(compiler), "FC_VERSION=" + fc], env=env)
            observed = dict(line.split("=", 1) for line in output.splitlines())
            abi = "4" if expect_old and gcc == 7 and not fc else "5"
            assert observed["LIBGFORTRAN_VERSION"] == abi, observed
            for variable in ("OPENBLAS_BB_URL", "CSL_BB_URL"):
                assert "-libgfortran" + abi in observed[variable], observed
            assert "libgfortran" not in observed["LIBSUITESPARSE_BB_URL"], observed
            results.append({"gcc_probe": gcc, "fortran_probe": fc or "absent",
                            "variables": observed})
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--expect-old", action="store_true", help="confirm both pre-repair defects")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="julia-kb-boundaries-") as temp:
        scratch = Path(temp)
        results = {"source": str(args.source), "expect_old": args.expect_old,
                   "gc": check_gc(args.source, scratch, args.expect_old),
                   "artifacts": check_artifacts(args.source, scratch, args.expect_old)}
    print(json.dumps(results, indent=2))
