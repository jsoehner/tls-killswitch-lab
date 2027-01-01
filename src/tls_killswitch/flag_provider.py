"""CNCF OpenFeature-compatible hot-reloaded file provider for the TLS 1.3 kill switch.

When `openfeature-sdk` is installed, this module registers a real OpenFeature
`AbstractProvider` so applications evaluate flags through the vendor-neutral
OpenFeature client API. In minimal environments without `openfeature-sdk`, it falls
back seamlessly to the identical file-backed evaluation API.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any, Optional

DEFAULT_FLAG_DOC: dict[str, Any] = {
    "$schema": "https://openfeature.dev/schemas/v0/flag-config.json",
    "schema_version": "1.0",
    "description": "Live hot-reloaded OpenFeature-compatible TLS 1.3 kill switch policy",
    "flags": {
        "tls-1-3-kill-switch": {
            "state": "ENABLED",
            "defaultVariant": "enforced",
            "variants": {"enforced": False, "fallback": True},
            "enabled": False,
        },
        "tls-auto-trip-threshold": {"value": 3},
        "tls-canary-required-passes": {"value": 3},
    },
    "metadata": {
        "owner": "platform-security",
        "reason": "Steady-state TLS 1.3 enforcement active.",
        "ticket_id": "",
        "updated_by": "system-init",
        "updated_at": "2026-12-29T00:00:00Z",
    },
}

try:
    from openfeature import api as _of_api
    from openfeature.evaluation_context import EvaluationContext as _OfEvalCtx
    from openfeature.flag_evaluation import FlagResolutionDetails as _OfFlagDetails
    from openfeature.provider import AbstractProvider as _OfAbstractProvider
    from openfeature.provider.metadata import Metadata as _OfMetadata

    _HAS_OPENFEATURE = True
except ImportError:  # pragma: no cover - exercised in minimal runtimes
    _HAS_OPENFEATURE = False
    _of_api = None
    _OfEvalCtx = None
    _OfFlagDetails = None
    _OfAbstractProvider = object
    _OfMetadata = None


class _OpenFeatureFileAdapter(_OfAbstractProvider):  # type: ignore[misc]
    """Thin OpenFeature AbstractProvider delegating to FileBackedKillSwitchProvider."""

    def __init__(self, store: "FileBackedKillSwitchProvider") -> None:
        self._store = store

    def get_metadata(self):
        return _OfMetadata(name="tls-killswitch-file-provider")

    def resolve_boolean_details(
        self,
        flag_key: str,
        default_value: bool,
        evaluation_context: Optional[_OfEvalCtx] = None,
    ):
        val = self._store._read_boolean_flag(flag_key, default_value)
        return _OfFlagDetails(value=val, variant="fallback" if val else "enforced", reason="FILE_WATCH")

    def resolve_integer_details(
        self,
        flag_key: str,
        default_value: int,
        evaluation_context: Optional[_OfEvalCtx] = None,
    ):
        val = self._store._read_int_flag(flag_key, default_value)
        return _OfFlagDetails(value=val, reason="FILE_WATCH")

    def resolve_string_details(
        self,
        flag_key: str,
        default_value: str,
        evaluation_context: Optional[_OfEvalCtx] = None,
    ):
        return _OfFlagDetails(value=default_value, reason="DEFAULT")

    def resolve_float_details(
        self,
        flag_key: str,
        default_value: float,
        evaluation_context: Optional[_OfEvalCtx] = None,
    ):
        return _OfFlagDetails(value=default_value, reason="DEFAULT")

    def resolve_object_details(
        self,
        flag_key: str,
        default_value: Any,
        evaluation_context: Optional[_OfEvalCtx] = None,
    ):
        return _OfFlagDetails(value=default_value, reason="DEFAULT")


class FileBackedKillSwitchProvider:
    """Hot-reloading JSON flag store with optional CNCF OpenFeature SDK wiring."""

    def __init__(self, flags_path: Path) -> None:
        self._lock = threading.RLock()
        self.flags_path = Path(flags_path)
        self._cached_mtime_ns: int = -1
        self._cached_doc: dict[str, Any] = {}
        self.provider_backend = "openfeature-sdk" if _HAS_OPENFEATURE else "builtin-openfeature-compat"
        self._ensure_file()
        self._reload_if_changed()

        self._of_client = None
        if _HAS_OPENFEATURE:
            domain = f"tls-killswitch-{id(self)}"
            _of_api.set_provider(_OpenFeatureFileAdapter(self), domain=domain)
            self._of_client = _of_api.get_client(domain=domain)

    def _ensure_file(self) -> None:
        self.flags_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.flags_path.is_file():
            self._atomic_write(DEFAULT_FLAG_DOC)

    def _atomic_write(self, doc: dict[str, Any]) -> None:
        payload = json.dumps(doc, indent=2) + "\n"
        fd, tmp_name = tempfile.mkstemp(prefix=".flags-", suffix=".tmp", dir=str(self.flags_path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.flags_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def _reload_if_changed(self) -> dict[str, Any]:
        with self._lock:
            if not self.flags_path.is_file():
                self._cached_doc = json.loads(json.dumps(DEFAULT_FLAG_DOC))
                self._cached_mtime_ns = -1
                return self._cached_doc
            mtime_ns = self.flags_path.stat().st_mtime_ns
            if mtime_ns != self._cached_mtime_ns:
                loaded = json.loads(self.flags_path.read_text(encoding="utf-8"))
                self._cached_doc = loaded
                self._cached_mtime_ns = mtime_ns
            return self._cached_doc

    def _read_boolean_flag(self, flag_key: str, default_value: bool) -> bool:
        doc = self._reload_if_changed()
        flag_cfg = doc.get("flags", {}).get(flag_key, {})
        if isinstance(flag_cfg, bool):
            return flag_cfg
        if "enabled" in flag_cfg:
            return bool(flag_cfg["enabled"])
        default_variant = flag_cfg.get("defaultVariant")
        variants = flag_cfg.get("variants", {})
        if default_variant in variants:
            return bool(variants[default_variant])
        return default_value

    def _read_int_flag(self, flag_key: str, default_value: int) -> int:
        doc = self._reload_if_changed()
        flag_cfg = doc.get("flags", {}).get(flag_key, {})
        if isinstance(flag_cfg, bool):
            # bool is a subclass of int; never treat True/False as a numeric flag.
            return max(1, int(default_value))
        if isinstance(flag_cfg, int):
            return max(1, flag_cfg)
        if not isinstance(flag_cfg, dict):
            return max(1, int(default_value))
        value = flag_cfg.get("value", default_value)
        try:
            return max(1, int(value))
        except (TypeError, ValueError):
            # Malformed flag values must never crash a live request path.
            return max(1, int(default_value))

    def get_kill_switch_enabled(self) -> bool:
        if self._of_client is not None:
            return bool(self._of_client.get_boolean_value("tls-1-3-kill-switch", False))
        return self._read_boolean_flag("tls-1-3-kill-switch", False)

    def get_auto_trip_threshold(self) -> int:
        if self._of_client is not None:
            return max(1, int(self._of_client.get_integer_value("tls-auto-trip-threshold", 3)))
        return self._read_int_flag("tls-auto-trip-threshold", 3)

    def get_canary_required_passes(self) -> int:
        if self._of_client is not None:
            return max(1, int(self._of_client.get_integer_value("tls-canary-required-passes", 3)))
        return self._read_int_flag("tls-canary-required-passes", 3)

    def get_policy_metadata(self) -> dict[str, Any]:
        doc = self._reload_if_changed()
        meta = dict(doc.get("metadata", {}))
        meta["provider_backend"] = self.provider_backend
        meta["flags_path"] = str(self.flags_path)
        return meta

    def get_raw_document(self) -> dict[str, Any]:
        """Return a deep copy of the live OpenFeature JSON document."""
        return json.loads(json.dumps(self._reload_if_changed()))

    def write_kill_switch_state(
        self,
        enabled: bool,
        reason: str,
        actor: str,
        ticket_id: str = "",
    ) -> None:
        with self._lock:
            doc = json.loads(json.dumps(self._reload_if_changed()))
            flags = doc.setdefault("flags", {})
            ks = flags.setdefault("tls-1-3-kill-switch", {})
            ks["state"] = "ENABLED"
            ks["variants"] = {"enforced": False, "fallback": True}
            ks["enabled"] = bool(enabled)
            ks["defaultVariant"] = "fallback" if enabled else "enforced"

            meta = doc.setdefault("metadata", {})
            meta["reason"] = reason
            meta["ticket_id"] = ticket_id
            meta["updated_by"] = actor
            meta["updated_at"] = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")

            self._atomic_write(doc)
            self._cached_doc = doc
            self._cached_mtime_ns = self.flags_path.stat().st_mtime_ns
