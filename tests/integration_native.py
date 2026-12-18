#!/usr/bin/env python3
"""End-to-end check of `hmail init` using the native (no Docker) dev runtime.

Bootstraps a throwaway Stalwart in a temp directory, then verifies what the
rest of h-mail relies on: accounts, JMAP submission, local delivery, IMAP
visibility of JMAP keywords, and the worker's impersonation boundary.

    python3 tests/integration_native.py

Needs outbound HTTPS once to download the Stalwart binary (cached in
.dev/native/bin) and free local ports 18080/2525/2587/2143.
"""

from __future__ import annotations

import imaplib
import os
import shutil
import socket
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

def main() -> int:
    for port in (18080, 2525, 2587, 2143):
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                print(f"port {port} is in use; stop the dev stack first (`./hmail down`)")
                return 2
    (ROOT / ".dev").mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="it-", dir=ROOT / ".dev"))
    os.environ["HMAIL_ENV_FILE"] = str(work / ".env")
    os.environ["HMAIL_NATIVE_DIR"] = str(work / "native")
    cached = ROOT / ".dev" / "native" / "bin" / "stalwart"
    if cached.exists():
        (work / "native" / "bin").mkdir(parents=True)
        shutil.copy2(cached, work / "native" / "bin" / "stalwart")

    from cli import bootstrap
    from cli.config import Config
    from cli.runtime import NativeRuntime
    from cli.stalwart import Stalwart, StalwartError
    from tests import checks

    report = checks.Report()

    cfg = Config()
    cfg.update(HMAIL_RUNTIME="native", HMAIL_DOMAIN="example.org", HMAIL_MAIL_HOST="mx.example.org",
               HMAIL_WEB_HOST="mail.example.org", HMAIL_MGMT_URL="http://127.0.0.1:18080", HMAIL_ACME_EMAIL="")
    runtime = NativeRuntime(cfg)
    try:
        result = bootstrap.init(cfg, runtime, first_user="alice", first_password=checks.PASSWORD, log=lambda m: print("   ", m))
        if not cached.exists():
            cached.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(runtime.bin, cached)
        report.check(".env was written with owner-only permissions",
                     (work / ".env").stat().st_mode & 0o777 == 0o600 and Config.load(work / ".env").initialised)
        try:
            Stalwart(cfg["HMAIL_MGMT_URL"], *result["setup_login"].split(":")).session()
            report.check("setup recovery admin is gone after init", False, "recovery login still accepted")
        except StalwartError:
            report.check("setup recovery admin is gone after init", True)
        checks.mail_checks(report, cfg, runtime,
                           lambda: imaplib.IMAP4("127.0.0.1", NativeRuntime.IMAP_PORT))
        checks.snooze_checks(report, cfg)
        checks.spam_checks(report, cfg, runtime)
        checks.account_checks(report, cfg, runtime)
        checks.submission_checks(report, cfg, runtime)
        checks.relay_checks(report, cfg, runtime, work)
        checks.front_checks(report, cfg, runtime, work)
        checks.monitoring_checks(report, cfg, runtime, work)
    finally:
        runtime.down()
        shutil.rmtree(work, ignore_errors=True)

    return report.finish()


if __name__ == "__main__":
    sys.exit(main())
