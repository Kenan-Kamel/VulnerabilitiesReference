# SQLite: CLI --safe bypass, zipfile heap overflow, vec1 SQL injection (December 2026)

This folder documents three SQLite vulnerabilities that I reported on the SQLite
bug forum on 2026-12-06. D. Richard Hipp fixed all three on trunk about an hour
later. None of them is in the core `libsqlite3` engine: one is in the `sqlite3`
command-line shell, one in the `zipfile` extension built into that shell, and one
in the optional `vec1` extension.

- **Vendor / product:** SQLite (`sqlite3` CLI, `ext/misc/zipfile.c`, `ext/vec1/vec1.c`)
- **Affected:** SQLite through 3.54.1 (each bug's range is listed below)
- **Fixed:** on trunk, check-ins `f6f39467a991998c`, `5b097bf056d3a1fa`,
  `49390d534d319afa` (2026-12-07); not yet in a release as of 2026-12-06 (newest
  release: 3.54.1)
- **Report:** [SQLite bug forum, thread ce170d32d6](https://sqlite.org/bugs/forumpost/ce170d32d6)
  (each fix check-in cites "bug report 2026-12-06T23:08:09Z")
- **CVE status:** CVE IDs requested from MITRE (SQLite is not a CNA and does not
  write CVEs; see https://sqlite.org/cves.html)
- **Public write-up:** [Three SQLite Bugs Fixed in an Hour](https://kenanalghythee.com/blog/sqlite-cli-safe-zipfile-vec1/)

Proofs of concept and my suggested patch are in [poc](./poc).

## Summary

| # | Vulnerability | Component | Type | CVSS 4.0 | CVSS 3.1 | Fix (fossil / git mirror) |
|---|---|---|---|---|---|---|
| 1 | `--safe` sandbox bypass on an existing database | `src/shell.c.in` | CWE-693 Protection Mechanism Failure | 8.4 High | 7.1 High | [`f6f39467a9`](https://sqlite.org/src/info/f6f39467a991998c) / [`c81af0a26c`](https://github.com/sqlite/sqlite/commit/c81af0a26cd76e432102fe3b3b8764f83ef87a54) |
| 2 | `fread(SIZE_MAX)` heap overflow on non-seekable files | `ext/misc/zipfile.c` | CWE-787 Out-of-bounds Write | 7.3 High | 7.0 High | [`5b097bf056`](https://sqlite.org/src/info/5b097bf056d3a1fa) / [`e48c8caeda`](https://github.com/sqlite/sqlite/commit/e48c8caeda727c9f1c2ba216df5a2630e0c7464e) |
| 3 | SQL injection via `vec1_train()` `progress` | `ext/vec1/vec1.c` | CWE-89 SQL Injection | 8.3 High | 6.5 Medium | [`49390d534d`](https://sqlite.org/src/info/49390d534d319afa) / [`b5cfd9aae8`](https://github.com/sqlite/sqlite/commit/b5cfd9aae8ea50bfb1a31b9171f06379220bb9f2) |

CVSS scores are my own assessment, scored for each feature's intended use rather
than the most dramatic scenario (for example, `--safe` is for running an untrusted
script locally, so bug 1 uses a local attack vector).

## Included vulnerabilities

1. **CLI `--safe` does not protect an existing database (SHELL-01)**
   - Component: `src/shell.c.in` (`main()` argument passes, `open_db()`, `safeModeAuth()`)
   - Summary: the first argument pass ignored `-safe`. If the database named on the
     command line already exists, it is opened between the two passes, while safe
     mode is still off, so `open_db()` registers the `fileio` (`fsdir`) and
     `zipfile` extensions. Safe mode is set in the second pass without removing them,
     and `safeModeAuth()` only checks `ATTACH` and specific function calls, not
     virtual tables. Under `sqlite3 --safe existing.db`, a script can read any file
     through `fsdir` and create files at any path through the `zipfile` table.
     `sqlite3 --safe new.db` is correctly blocked.
   - Note: 3.54.1 added the guard that keeps `fileio` out of safe mode; in 3.54.0
     and earlier, `fsdir` was registered regardless of `--safe`. On trunk, the
     same check-in also fixed two unreleased variants: the `.safe` dot-command
     skipping the active connection, and the `.safe` line emitted by `.recover`
     never taking effect.
   - Affected: `sqlite3` CLI through 3.54.1
   - Fix: [check-in f6f39467a991998c](https://sqlite.org/src/info/f6f39467a991998c),
     "Enable safe mode before the CLI opens an existing database file, and make
     .safe also remove unsafe functions and virtual tables." (sets
     `bSafeMode`/`bSafeModePersist` in the first pass; `.safe` visits `p->db`;
     test in `test/shell2.test`)
   - Attack complexity: Low. One command: `sqlite3 --safe existing.db < untrusted.sql`.
   - CVSS 4.0: 8.4 High (`CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N`)
   - CVSS 3.1: 7.1 High (`AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N`)
   - PoC: [poc/shell01/run_shell01_poc.sh](./poc/shell01/run_shell01_poc.sh)
     (cases B and C exercise the trunk-only variants)

2. **zipfile passes `(size_t)-1` to `fread()` for non-seekable files (ZIP-01)**
   - Component: `ext/misc/zipfile.c` (`zipfileReadEOCD`, `zipfileReadData`)
   - Summary: `zipfileReadEOCD()` does not check `fseek()`/`ftell()`. On a FIFO, pipe
     or `/dev/stdin`, `ftell()` returns -1, so `nRead` is -1 and `zipfileReadData()`
     calls `fread(aRead, 1, (long)-1, pFile)` into the 200 KiB buffer from
     `zipfileConnect()` (part of a 204,912-byte allocation).
   - Platform impact: Linux glibc and musl fail safely (the kernel rejects the
     ~2^64-byte `read()`/`readv()`; confirmed with `strace`). macOS/FreeBSD libc (and
     likely the Windows CRT) copy chunk by chunk until EOF, so attacker-supplied bytes
     overflow the heap allocation. Not run on a real Mac: the harness compiles
     `zipfile.c` with a FreeBSD-style chunked `fread()`, and ASan reports
     `heap-buffer-overflow WRITE of size 4096 ... 0 bytes after 204912-byte region`
     allocated in `zipfileConnect`.
   - Trigger: `SELECT * FROM zipfile('/path/to/fifo')` or `/dev/stdin` with more than
     200 KiB of input
   - Affected: 3.22.0 through 3.54.1 (`zipfile` is built into the CLI when zlib is available)
   - Fix: [check-in 5b097bf056d3a1fa](https://sqlite.org/src/info/5b097bf056d3a1fa),
     "report an error when the size of the archive file cannot be determined"
     (test in `test/zipfile.test`)
   - Attack complexity: Low on an affected platform; requires macOS/BSD-style
     `fread()` and a zip path that is a pipe or FIFO fed by the attacker.
   - CVSS 4.0: 7.3 High (`CVSS:4.0/AV:L/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`)
   - CVSS 3.1: 7.0 High (`AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H`)
   - PoC: [poc/zip01](./poc/zip01) (`run_zip01_poc.sh` runs the real CLI on a FIFO,
     then the ASan harness)

3. **SQL injection via the `progress` option of `vec1_train()` (VEC1-08)**
   - Component: `ext/vec1/vec1.c` (`vec1TrainPrepareLog`, training config parser)
   - Summary: the `progress` value from the JSON config is spliced unquoted into
     `sqlite3_mprintf("SELECT %s(?, ?)", p->zLogFunction)` and prepared on the
     caller's connection. An application that passes untrusted config as a bound
     parameter still has it executed as SQL: the PoC reads a hidden `secrets` table
     and the value returns in the error message. Any registered function can be
     called, including `SQLITE_DIRECTONLY` and side-effecting ones. `vec1_train()`
     is itself `SQLITE_DIRECTONLY`, so this needs an application that passes
     attacker-influenced config.
   - Affected: 3.54.0 and 3.54.1 (`ext/vec1`, loadable extension; the `progress`
     option is not in 3.53.x; not built into the CLI)
   - Fix: [check-in 49390d534d319afa](https://sqlite.org/src/info/49390d534d319afa),
     quotes the name with `"%w"` so it can only name a function (test in
     `ext/vec1/test/vec1config.test`). My suggested patch additionally restricted it
     to a plain identifier.
   - Attack complexity: Low once an application loads vec1 and forwards
     user-supplied training config.
   - CVSS 4.0: 8.3 High (`CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N`)
   - CVSS 3.1: 6.5 Medium (`AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N`)
   - PoC: [poc/vec1_08/vec1_08_bound_param.c](./poc/vec1_08/vec1_08_bound_param.c)

## Suggested patch

[poc/sqlite-safe-zipfile-vec1-fix.patch](./poc/sqlite-safe-zipfile-vec1-fix.patch) is the
patch sent with the report (against trunk `f287777`). Upstream's fixes differ in
detail; the check-ins above are authoritative.

## Not claimed

During the same audit I also found four other bugs in `ext/vec1` and
`ext/recover` that another reporter submitted first; SQLite fixed them on
2026-12-04/05, before my report. Other candidates were low impact or did not
reproduce and were not reported.

## Timeline

- **2026-12-06 23:08 UTC**: Reported on the SQLite bug forum with PoCs and a suggested patch.
- **2026-12-07 00:10–00:13 UTC**: All three fixed on trunk by D. Richard Hipp.
- **2026-12-06**: Public write-up.
- **Pending**: next SQLite release; CVE IDs from MITRE.

## Disclosure / MITRE submitter

- Original reporter / found by: **Kenan Alghythee**

## Credits

**Kenan Alghythee**, SySec Research Group, University of Illinois Chicago

Thanks to D. Richard Hipp for fixing all three within the hour.
