"""Optional, narrowly scoped ASS Cookie v1 consumer for a single NetEase account."""
from __future__ import annotations

import json
import math
import os
import re
import stat
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from uuid import UUID

ORIGIN = "https://music.163.com"
MAX_COOKIE_BYTES = 262144
TOKEN = re.compile(r"ass_[0-9a-f]{32}_[A-Za-z0-9_-]{43}")
ACCOUNT = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")
OCTETS = re.compile(r"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+")
COOKIE_NAMES = ("MUSIC_U", "__csrf")


class AssCookieError(RuntimeError):
    """Only static error codes are emitted, never credentials or remote content."""


def _json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError
            result[key] = value
        return result

    def invalid_constant(_):
        raise ValueError

    data = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)
    if not isinstance(data, dict):
        raise ValueError
    return data


def _private_file(path, limit):
    if not os.path.isabs(path):
        raise ValueError
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > limit:
            raise ValueError
        with os.fdopen(os.dup(fd), "rb") as stream:
            raw = stream.read(limit + 1)
        if not raw or len(raw) > limit:
            raise ValueError
        return raw
    finally:
        os.close(fd)


def _time(value):
    if not isinstance(value, str):
        raise ValueError
    result = datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise ValueError
    return result


def _canonical_uuid(value):
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError
    return value


@dataclass(frozen=True)
class AssConfig:
    origin: str
    key_file: str = field(repr=False)
    key_id: str
    tenant_id: str
    secret_id: str
    account_id: str
    netease_user_id: int

    @property
    def secret_name(self):
        return f"cookie.netease.{self.account_id}"

    @classmethod
    def load(cls, path):
        try:
            data = _json(_private_file(path, 4096))
            if set(data) != set(cls.__dataclass_fields__):
                raise ValueError
            config = cls(**data)
            p = urllib.parse.urlsplit(config.origin)
            if (
                p.scheme != "https"
                or config.origin != f"https://{p.netloc}"
                or p.username is not None
                or p.password is not None
                or not p.hostname
                or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", p.hostname)
                or (p.port is not None and not 1 <= p.port <= 65535)
                or not os.path.isabs(config.key_file)
                or not ACCOUNT.fullmatch(config.account_id)
                or type(config.netease_user_id) is not int
                or not 1 <= config.netease_user_id < 10**20
            ):
                raise ValueError
            for value in (config.key_id, config.tenant_id, config.secret_id):
                _canonical_uuid(value)
            return config
        except Exception:
            raise AssCookieError("invalid_ass_config") from None


class RefuseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def session_cookie(raw, account_id, *, now=None):
    """Return the two session cookies, never a broader browser header."""
    now = now or datetime.now(timezone.utc)
    try:
        if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_COOKIE_BYTES:
            raise ValueError
        d = _json(raw)
        required = {
            "format", "schema_version", "site_id", "account_id", "producer_id",
            "snapshot_id", "ordering_mode", "snapshot_created_at", "observed_at",
            "state", "source_origins", "cookies",
        }
        if (
            set(d) - {"reason"} != required
            or d["format"] != "ass-cookie-session"
            or type(d["schema_version"]) is not int or d["schema_version"] != 1
            or d["site_id"] != "netease" or d["account_id"] != account_id
            or d["source_origins"] != [ORIGIN] or d["state"] != "captured"
            or d.get("reason") is not None or d["ordering_mode"] != "snapshot_created_at"
            or not isinstance(d["cookies"], list) or not 1 <= len(d["cookies"]) <= 500
        ):
            raise ValueError
        _canonical_uuid(d["producer_id"])
        _canonical_uuid(d["snapshot_id"])
        created_at, observed_at = _time(d["snapshot_created_at"]), _time(d["observed_at"])
        if created_at > observed_at or not -60 <= (now - observed_at).total_seconds() <= 3600:
            raise AssCookieError("cookie_observation_expired")
        selected = {}
        identities = set()
        fields = {"name", "value", "domain", "path", "hostOnly", "secure", "httpOnly",
                  "sameSite", "session", "storeId"}
        for cookie in d["cookies"]:
            if not isinstance(cookie, dict) or set(cookie) - {"expirationDate"} != fields:
                raise ValueError
            name, value, domain, path = (
                cookie["name"], cookie["value"], cookie["domain"], cookie["path"]
            )
            expires = cookie.get("expirationDate")
            if (
                any(type(cookie[k]) is not bool for k in ("hostOnly", "secure", "httpOnly", "session"))
                or not isinstance(name, str) or not name or len(name) > 128
                or not isinstance(value, str) or len(value.encode("utf-8")) > 16384
                or any(ord(char) < 32 or ord(char) == 127 for char in value)
                or domain not in {"music.163.com", ".music.163.com", "163.com", ".163.com"}
                or (cookie["hostOnly"] and domain != "music.163.com")
                or not isinstance(path, str) or not path.startswith("/") or len(path) > 1024
                or cookie["storeId"] != "0"
                or cookie["sameSite"] not in {"no_restriction", "lax", "strict", "unspecified"}
                or cookie["session"] != (expires is None)
                or (expires is not None and (type(expires) not in (int, float)
                    or not math.isfinite(expires) or expires <= 0))
            ):
                raise ValueError
            identity = (name, domain.lstrip("."), path, cookie["hostOnly"])
            if identity in identities:
                raise ValueError
            identities.add(identity)
            if name not in COOKIE_NAMES or path != "/":
                continue
            if expires is not None and expires <= now.timestamp():
                continue
            if name in selected or not OCTETS.fullmatch(value):
                raise AssCookieError("cookie_selection_invalid")
            selected[name] = value
        if set(selected) != set(COOKIE_NAMES):
            raise AssCookieError("cookie_required_missing")
        return "; ".join(f"{name}={selected[name]}" for name in COOKIE_NAMES)
    except AssCookieError:
        raise
    except Exception:
        raise AssCookieError("invalid_cookie_bundle") from None


class AssCookieSource:
    def __init__(self, config: AssConfig, opener=None):
        self.config = config
        self._opener = opener or urllib.request.build_opener(
            urllib.request.ProxyHandler({}), RefuseRedirect()
        )

    def _get(self, path, token, limit=8192):
        try:
            req = urllib.request.Request(
                self.config.origin + path,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            )
            with self._opener.open(req, timeout=4) as response:
                if response.status != 200:
                    raise ValueError
                raw = response.read(limit + 1)
            if len(raw) > limit:
                raise ValueError
            return _json(raw)
        except Exception:
            raise AssCookieError("ass_read_unavailable") from None

    def read(self):
        c = self.config
        try:
            token = _private_file(c.key_file, 130).removesuffix(b"\n").decode("ascii")
            if not TOKEN.fullmatch(token):
                raise ValueError
        except Exception:
            raise AssCookieError("invalid_ass_read_key") from None
        try:
            status = self._get("/api/v1/secrets/access-status", token)
            now = datetime.now(timezone.utc)
            expires = status["expires_at"]
            if (
                status["key_id"] != c.key_id or status["tenant_id"] != c.tenant_id
                or type(status["active_grant_count"]) is not int or status["active_grant_count"] != 1
                or status["value_scope_authorized"] is not True
                or type(status["revision"]) is not int or status["revision"] < 1
                or not -5 <= (now - _time(status["checked_at"])).total_seconds() <= 60
                or (expires is not None and _time(expires) <= now)
            ):
                raise AssCookieError("ass_read_scope_mismatch")
            path = f"/api/v1/secrets/{c.secret_name}"

            def version(meta):
                v = meta.get("current_version")
                if (meta.get("name") != c.secret_name or meta.get("id") != c.secret_id
                        or type(v) is not int or v < 1):
                    raise AssCookieError("ass_secret_binding_changed")
                return v

            original_version = version(self._get(path + "/metadata", token))
            value = self._get(path + "/value", token, 6 * MAX_COOKIE_BYTES + 8192)
            if (
                value.get("name") != c.secret_name or type(value.get("version")) is not int
                or original_version != value["version"]
                or original_version != version(self._get(path + "/metadata", token))
            ):
                raise AssCookieError("ass_secret_binding_changed")
            return session_cookie(value.get("value"), c.account_id, now=now)
        except AssCookieError:
            raise
        except Exception:
            raise AssCookieError("ass_invalid_response") from None
