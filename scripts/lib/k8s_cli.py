#!/usr/bin/env python3
"""Shared kubectl CLI helper with bounded timeouts and safe subprocess defaults."""

from __future__ import annotations

import json
import subprocess
from typing import Any


def kubectl_json(
    *args: str,
    request_timeout: str = "30s",
    timeout: int = 60,
    error_cls: type[BaseException] = SystemExit,
    error_prefix: str = "kubectl failed or timed out",
    default_on_error: Any = ...,
) -> Any:
    """Run `kubectl --request-timeout=<t> <args> -o json` and return parsed JSON."""
    cmd = ["kubectl", f"--request-timeout={request_timeout}", *args, "-o", "json"]
    try:
        result = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        if default_on_error is not ...:
            return default_on_error
        raise error_cls(f"{error_prefix}: {exc}") from None
    if result.returncode != 0:
        if default_on_error is not ...:
            return default_on_error
        detail = result.stderr.strip() or f"exit status {result.returncode}"
        raise error_cls(detail)
    try:
        return json.loads(result.stdout)
    except ValueError:
        if default_on_error is not ...:
            return default_on_error
        raise error_cls("Kubernetes API returned invalid JSON") from None
