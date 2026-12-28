#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_time."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_time.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_time_lib.h"

static void check_roundtrip(int64_t epoch, const char *expected_iso, uint32_t expected_wday) {
    DateTimeUtc dt = {0};
    assert(time_from_unix(epoch, &dt) == 0);
    assert(dt.weekday == expected_wday);

    int64_t back = -1;
    assert(time_to_unix(dt, &back) == 0);
    assert(back == epoch);

    uint8_t buf[24];
    int64_t n = time_format_rfc3339(epoch, buf, sizeof(buf));
    assert(n == 20);
    assert(memcmp(buf, expected_iso, 20) == 0);

    int64_t parsed = -1;
    assert(time_parse_rfc3339(buf, 20, &parsed) == 0);
    assert(parsed == epoch);
}

int main(void) {
    // 1. Leap year rules (divisible by 4, 100, 400)
    assert(time_is_leap_year(1970) == 0);
    assert(time_is_leap_year(2000) == 1);
    assert(time_is_leap_year(2100) == 0);
    assert(time_is_leap_year(2024) == 1);
    assert(time_is_leap_year(2400) == 1);
    assert(time_days_in_month(2024, 2) == 29);
    assert(time_days_in_month(2100, 2) == 28);
    assert(time_days_in_month(2026, 13) == -1);

    // 2. Key epoch vectors: Unix 0, Y2K leap day, Y2038+1, 2026-12-14, year 9999 max
    check_roundtrip(0LL, "1970-01-01T00:00:00Z", 4);            // Thursday
    check_roundtrip(951782400LL, "2000-02-29T00:00:00Z", 2);    // Tuesday
    check_roundtrip(2147483648LL, "2038-01-19T03:14:08Z", 2);   // Y2038 + 1s (Tuesday)
    check_roundtrip(1797206400LL, "2026-12-14T00:00:00Z", 1);   // Monday
    check_roundtrip(253402300799LL, "9999-12-31T23:59:59Z", 5); // Friday

    // 3. Lowercase 't'/'z' RFC 3339 parsing
    int64_t parsed = 0;
    assert(time_parse_rfc3339((const uint8_t *)"2024-02-29t12:34:56z", 20, &parsed) == 0);
    assert(parsed == 1709210096LL);

    // 4. Adversarial rejections (non-leap Feb 29, negative epoch, buffer small, bad syntax)
    assert(time_parse_rfc3339((const uint8_t *)"2023-02-29T00:00:00Z", 20, &parsed) == -2);
    assert(time_parse_rfc3339((const uint8_t *)"2100-02-29T00:00:00Z", 20, &parsed) == -2);
    assert(time_parse_rfc3339((const uint8_t *)"1969-12-31T23:59:59Z", 20, &parsed) == -2);
    assert(time_parse_rfc3339((const uint8_t *)"2026-12-14 00:00:00Z", 20, &parsed) == -3);
    assert(time_parse_rfc3339((const uint8_t *)"2026-12-14T00:00:00", 19, &parsed) == -3);

    DateTimeUtc dt = {0};
    assert(time_from_unix(-1LL, &dt) == -2);
    assert(time_from_unix(253402300800LL, &dt) == -2);

    uint8_t small[19];
    assert(time_format_rfc3339(0LL, small, sizeof(small)) == -1);

    // 5. Null pointers and corrupted struct fields fail closed
    DateTimeUtc valid_dt = {0};
    assert(time_from_unix(0LL, &valid_dt) == 0);
    assert(time_from_unix(0LL, NULL) == -4);
    assert(time_to_unix(valid_dt, NULL) == -4);
    DateTimeUtc bad_wday = valid_dt;
    bad_wday.weekday = 7;
    int64_t sink = 0;
    assert(time_to_unix(bad_wday, &sink) == -2);
    DateTimeUtc bad_month = valid_dt;
    bad_month.month = 0;
    assert(time_to_unix(bad_month, &sink) == -2);
    assert(time_format_rfc3339(0LL, NULL, 20) == -4);
    assert(time_format_rfc3339(0LL, NULL, 0) == -1);
    uint8_t ok_buf[20];
    assert(time_format_rfc3339(0LL, ok_buf, 19) == -1);
    assert(time_parse_rfc3339(NULL, 20, &parsed) == -4);
    assert(time_parse_rfc3339(NULL, 0, &parsed) == -3);
    assert(time_parse_rfc3339((const uint8_t *)"2024-02-29T12:34:56Z", 20, NULL) == -4);

    // 6. Deterministic leap-century, overflow epoch & malformed RFC 3339 corpus
    assert(time_is_leap_year(1900) == 0);
    assert(time_is_leap_year(2000) == 1);
    assert(time_is_leap_year(2100) == 0);
    assert(time_is_leap_year(2200) == 0);
    assert(time_is_leap_year(2300) == 0);
    assert(time_is_leap_year(2400) == 1);
    assert(time_is_leap_year(-400) == 1);
    assert(time_is_leap_year(-1) == 0);
    assert(time_days_in_month(2000, 2) == 29);
    assert(time_days_in_month(1900, 2) == 28);
    assert(time_days_in_month(2400, 2) == 29);
    assert(time_days_in_month(2026, 0) == -1);
    assert(time_days_in_month(2026, 14) == -1);
    assert(time_days_in_month(2026, 0xFFFFFFFFU) == -1);
    static const int64_t month_days[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    for (uint32_t m = 1; m <= 12; m++) {
        int64_t leap_exp = month_days[m - 1] + (m == 2 ? 1 : 0);
        assert(time_days_in_month(2024, m) == leap_exp);
        assert(time_days_in_month(2023, m) == month_days[m - 1]);
    }

    // Extreme epochs fail closed with TIME_ERR_RANGE (-2) and no signed overflow
    assert(time_from_unix(INT64_MIN, &dt) == -2);
    assert(time_from_unix(INT64_MAX, &dt) == -2);
    assert(time_from_unix(253402300800LL, &dt) == -2);
    assert(time_from_unix(-1LL, &dt) == -2);
    assert(time_format_rfc3339(-1LL, ok_buf, 20) == -2);
    assert(time_format_rfc3339(253402300800LL, ok_buf, 20) == -2);
    assert(time_format_rfc3339(INT64_MIN, ok_buf, 20) == -2);
    assert(time_format_rfc3339(INT64_MAX, ok_buf, 20) == -2);

    static const DateTimeUtc invalid_ts[] = {
        {1969, 12, 31, 23, 59, 59, 3},
        {10000, 1, 1, 0, 0, 0, 4},
        {2026, 0, 1, 0, 0, 0, 4},
        {2026, 13, 1, 0, 0, 0, 4},
        {2026, 1, 0, 0, 0, 0, 4},
        {2026, 1, 32, 0, 0, 0, 4},
        {2026, 2, 29, 0, 0, 0, 4},
        {2026, 4, 31, 0, 0, 0, 4},
        {2026, 1, 1, 24, 0, 0, 4},
        {2026, 1, 1, 0, 60, 0, 4},
        {2026, 1, 1, 0, 0, 60, 4},
        {2026, 1, 1, 0, 0, 0, 7},
    };
    for (size_t i = 0; i < sizeof(invalid_ts) / sizeof(invalid_ts[0]); i++) {
        int64_t out = -123;
        assert(time_to_unix(invalid_ts[i], &out) == -2);
        assert(out == -123);
    }
    DateTimeUtc huge_dt = {0};
    huge_dt.year = INT64_MIN;
    assert(time_to_unix(huge_dt, &sink) == -2);
    huge_dt.year = INT64_MAX;
    assert(time_to_unix(huge_dt, &sink) == -2);

    // Malformed RFC 3339 syntax corpus -> TIME_ERR_SYNTAX (-3)
    static const char *bad_syntax[] = {
        "2024-02-29T12:34:56",
        "2024-02-29T12:34:56Z ",
        "2024/02/29T12:34:56Z",
        "2024-02-29 12:34:56Z",
        "2024-02-29T12-34:56Z",
        "2024-02-29T12:34-56Z",
        "2024-02-29T12:34:56+",
        "202a-02-29T12:34:56Z",
        "2024-0b-29T12:34:56Z",
        "2024-02-2cT12:34:56Z",
        "2024-02-29T1d:34:56Z",
        "2024-02-29T12:3e:56Z",
        "2024-02-29T12:34:5fZ",
    };
    for (size_t i = 0; i < sizeof(bad_syntax) / sizeof(bad_syntax[0]); i++) {
        size_t slen = strlen(bad_syntax[i]);
        assert(time_parse_rfc3339((const uint8_t *)bad_syntax[i], slen, &parsed) == -3);
    }
    // Syntactically valid timestamps with out-of-range calendar fields -> -2
    static const char *bad_calendar[] = {
        "0000-01-01T00:00:00Z",
        "1969-12-31T23:59:59Z",
        "2024-00-01T00:00:00Z",
        "2024-13-01T00:00:00Z",
        "2024-01-00T00:00:00Z",
        "2024-01-32T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2024-02-30T00:00:00Z",
        "2024-04-31T00:00:00Z",
        "2024-01-01T24:00:00Z",
        "2024-01-01T00:60:00Z",
        "2024-01-01T00:00:60Z",
    };
    for (size_t i = 0; i < sizeof(bad_calendar) / sizeof(bad_calendar[0]); i++) {
        parsed = -1;
        assert(time_parse_rfc3339((const uint8_t *)bad_calendar[i], 20, &parsed) == -2);
        assert(parsed == -1);
    }

    // Deterministic PRNG epoch corpus: convert, format, parse & round-trip
    uint64_t lcg = 0x9E3779B97F4A7C15ULL;
    for (int i = 0; i < 256; i++) {
        lcg = lcg * 6364136223846793005ULL + 1442695040888963407ULL;
        int64_t epoch = (int64_t)(lcg % 253402300800ULL);
        DateTimeUtc g = {0};
        assert(time_from_unix(epoch, &g) == 0);
        assert(g.year >= 1970 && g.year <= 9999);
        assert(g.month >= 1 && g.month <= 12);
        assert(g.day >= 1 && g.day <= (uint32_t)time_days_in_month(g.year, g.month));
        assert(g.hour <= 23 && g.minute <= 59 && g.second <= 59 && g.weekday <= 6);
        assert(g.weekday == (uint32_t)(((uint64_t)epoch / 86400ULL + 4ULL) % 7ULL));
        int64_t back = -1;
        assert(time_to_unix(g, &back) == 0 && back == epoch);
        uint8_t fbuf[24];
        memset(fbuf, 0x5A, sizeof(fbuf));
        assert(time_format_rfc3339(epoch, fbuf, sizeof(fbuf)) == 20);
        char expect[21];
        snprintf(
            expect,
            sizeof(expect),
            "%04d-%02u-%02uT%02u:%02u:%02uZ",
            (int)g.year,
            g.month,
            g.day,
            g.hour,
            g.minute,
            g.second
        );
        assert(memcmp(fbuf, expect, 20) == 0);
        assert(fbuf[20] == 0x5A);
        int64_t rt = -1;
        assert(time_parse_rfc3339(fbuf, 20, &rt) == 0 && rt == epoch);
    }

    printf("[fmx_time] PASS: Howard Hinnant 1970-9999 Y2038-safe UTC + RFC 3339 gates");
    return 0;
}
"""


def run(cmd: list[str], cwd: Path) -> str:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_time wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_time_") as td:
        work = Path(td)
        diag = work / "fmx_time.diag"
        emit_prefix = work / "fmx_time_lib"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)

        host_c = work / "host_c.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        host_bin = work / "host_c"
        run(
            [
                *cc,
                "-std=c23",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                f"-I{work}",
                f"-I{args.runtime_dir}",
                str(host_c),
                str(emit_prefix.with_suffix(".c")),
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )
        print(run([str(host_bin)], cwd=work))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
