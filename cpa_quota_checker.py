#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import csv
import dataclasses
import datetime as dt
import json
import os
import queue
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

try:
    import requests
except ImportError:  # pragma: no cover - handled at runtime
    requests = None


USAGE_URL = "https://chatgpt.com/backend-api/wham/usage"
TOKEN_URL = "https://auth.openai.com/oauth/token"
CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
DEFAULT_UA = "codex_cli_rs/0.76.0 (Debian 13.0.0; x86_64) WindowsTerminal"
AUTH_CLAIM = "https://api.openai.com/auth"
PROFILE_CLAIM = "https://api.openai.com/profile"
SUPPORTED_PROXY_SCHEMES = {"http", "https", "socks5", "socks5h"}
FORMAT_NONE = "none"
FORMAT_CPA = "cpa"
FORMAT_CODEX_CLI = "codex_cli"
FORMAT_SUB2API = "sub2api"
FORMAT_UNKNOWN = "unknown"
OUTPUT_FORMATS = {FORMAT_NONE, FORMAT_CPA, FORMAT_CODEX_CLI, FORMAT_SUB2API}
FORMAT_LABELS = {
    FORMAT_NONE: "不改变",
    FORMAT_CPA: "CPA",
    FORMAT_CODEX_CLI: "Codex CLI auth",
    FORMAT_SUB2API: "sub2api",
    FORMAT_UNKNOWN: "未知",
}
FORMAT_VALUES_BY_LABEL = {label: value for value, label in FORMAT_LABELS.items()}


def app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


CONFIG_PATH = app_dir() / "cpa_quota_checker_config.json"


@dataclasses.dataclass
class CheckerConfig:
    folder: str = "."
    proxy_address: str = ""
    output_format: str = FORMAT_NONE
    timeout: float = 20.0
    workers: int = 24
    recursive: bool = False
    rename_invalid: bool = True
    rename_check_failed: bool = False
    write_refreshed_tokens: bool = True
    usage_url: str = USAGE_URL
    token_url: str = TOKEN_URL
    user_agent: str = DEFAULT_UA


@dataclasses.dataclass
class AuthInfo:
    access_token: str = ""
    refresh_token: str = ""
    id_token: str = ""
    account_ids: list[str] = dataclasses.field(default_factory=list)
    email: str = ""
    name: str = ""
    plan_type: str = ""
    chatgpt_user_id: str = ""
    client_id: str = ""
    expires_at: int | None = None
    source_format: str = FORMAT_UNKNOWN
    token_container: dict[str, Any] | None = None

    @property
    def account_id(self) -> str:
        return self.account_ids[0] if self.account_ids else ""


@dataclasses.dataclass
class CheckResult:
    path: str
    file: str
    status: str
    source_format: str = FORMAT_UNKNOWN
    email: str = ""
    account_id: str = ""
    quota: str = ""
    message: str = ""
    renamed_to: str = ""
    converted_to: str = ""
    converted_path: str = ""
    http_status: int | None = None
    refreshed: bool = False


class CheckError(Exception):
    def __init__(self, message: str, *, http_status: int | None = None, data: Any = None):
        super().__init__(message)
        self.http_status = http_status
        self.data = data


def require_requests() -> None:
    if requests is None:
        raise RuntimeError(
            "缺少依赖 requests。请先运行：python -m pip install -r requirements.txt"
        )


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat().replace("+00:00", "Z")


def decode_jwt_payload(token: str) -> dict[str, Any]:
    if not token or token.count(".") < 2:
        return {}
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        raw = base64.urlsafe_b64decode(payload.encode("ascii"))
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _strings(*values: Any) -> list[str]:
    out: list[str] = []
    for value in values:
        if isinstance(value, str) and value.strip():
            item = value.strip()
            if item not in out:
                out.append(item)
    return out


def _claim_account_ids(claims: dict[str, Any]) -> list[str]:
    auth = claims.get(AUTH_CLAIM)
    if not isinstance(auth, dict):
        auth = {}
    return _strings(
        auth.get("chatgpt_account_id"),
        claims.get("chatgpt_account_id"),
        auth.get("account_id"),
        claims.get("account_id"),
    )


def _claim_email(claims: dict[str, Any]) -> str:
    profile = claims.get(PROFILE_CLAIM)
    if not isinstance(profile, dict):
        profile = {}
    emails = _strings(claims.get("email"), profile.get("email"))
    return emails[0] if emails else ""


def normalize_output_format(value: str) -> str:
    item = (value or FORMAT_NONE).strip().lower().replace("-", "_")
    if item in {"keep", "no_change", "unchanged"}:
        item = FORMAT_NONE
    if item not in OUTPUT_FORMATS:
        return FORMAT_NONE
    return item


def format_label(value: str) -> str:
    return FORMAT_LABELS.get(value, FORMAT_LABELS[FORMAT_UNKNOWN])


def detect_source_format(data: Any) -> str:
    if not isinstance(data, dict):
        return FORMAT_UNKNOWN
    accounts = data.get("accounts")
    if isinstance(accounts, list) and accounts and isinstance(accounts[0], dict):
        credentials = accounts[0].get("credentials")
        if isinstance(credentials, dict) and (
            "access_token" in credentials or "refresh_token" in credentials
        ):
            return FORMAT_SUB2API
    tokens = data.get("tokens")
    if isinstance(tokens, dict) and (
        "access_token" in tokens or "refresh_token" in tokens or data.get("auth_mode") == "chatgpt"
    ):
        return FORMAT_CODEX_CLI
    if isinstance(data.get("access_token"), str) or isinstance(data.get("refresh_token"), str):
        return FORMAT_CPA
    return FORMAT_UNKNOWN


def _sub2api_account(data: dict[str, Any]) -> dict[str, Any] | None:
    accounts = data.get("accounts")
    if isinstance(accounts, list) and accounts and isinstance(accounts[0], dict):
        return accounts[0]
    return None


def _containers(data: dict[str, Any]) -> list[dict[str, Any]]:
    containers: list[dict[str, Any]] = []
    account = _sub2api_account(data)
    if account:
        credentials = account.get("credentials")
        if isinstance(credentials, dict):
            containers.append(credentials)
        containers.append(account)
    tokens = data.get("tokens")
    if isinstance(tokens, dict):
        containers.append(tokens)
    containers.append(data)
    credentials = data.get("credentials")
    if isinstance(credentials, dict):
        containers.append(credentials)
    return containers


def _first(containers: list[dict[str, Any]], *keys: str) -> str:
    for container in containers:
        for key in keys:
            value = container.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


def _first_int(containers: list[dict[str, Any]], *keys: str) -> int | None:
    for container in containers:
        for key in keys:
            value = container.get(key)
            if isinstance(value, int):
                return value
            if isinstance(value, float):
                return int(value)
            if isinstance(value, str) and value.strip().isdigit():
                return int(value.strip())
    return None


def extract_auth_info(data: Any) -> AuthInfo:
    if not isinstance(data, dict):
        return AuthInfo()

    source_format = detect_source_format(data)
    containers = _containers(data)
    token_container = next(
        (
            c
            for c in containers
            if isinstance(c.get("access_token"), str)
            or isinstance(c.get("accessToken"), str)
            or isinstance(c.get("refresh_token"), str)
        ),
        data,
    )

    access_token = _first(containers, "access_token", "accessToken")
    refresh_token = _first(containers, "refresh_token", "refreshToken")
    id_token = _first(containers, "id_token", "idToken")

    id_claims = decode_jwt_payload(id_token)
    access_claims = decode_jwt_payload(access_token)
    access_auth = access_claims.get(AUTH_CLAIM)
    if not isinstance(access_auth, dict):
        access_auth = {}
    id_auth = id_claims.get(AUTH_CLAIM)
    if not isinstance(id_auth, dict):
        id_auth = {}

    account_ids = _strings(
        _first(containers, "chatgpt_account_id", "chatgptAccountId"),
        _first(containers, "account_id", "accountId"),
        _first(containers, "organization_id", "organizationId"),
        *_claim_account_ids(id_claims),
        *_claim_account_ids(access_claims),
    )
    email = _first(containers, "email", "name") or _claim_email(id_claims) or _claim_email(access_claims)
    name = _first(containers, "name") or email
    plan_type = (
        _first(containers, "chatgpt_plan_type", "plan_type", "planType")
        or str(access_auth.get("chatgpt_plan_type") or id_auth.get("chatgpt_plan_type") or "")
    )
    expires_at = _first_int(containers, "expires_at", "expiresAt")
    exp = access_claims.get("exp")
    if expires_at is None and isinstance(exp, (int, float)):
        expires_at = int(exp)

    return AuthInfo(
        access_token=access_token,
        refresh_token=refresh_token,
        id_token=id_token,
        account_ids=account_ids,
        email=email,
        name=name,
        plan_type=plan_type,
        chatgpt_user_id=str(access_auth.get("chatgpt_user_id") or id_auth.get("chatgpt_user_id") or ""),
        client_id=str(access_claims.get("client_id") or CLIENT_ID),
        expires_at=expires_at,
        source_format=source_format,
        token_container=token_container,
    )


def token_expired_or_soon(token: str, skew_seconds: int = 60) -> bool:
    claims = decode_jwt_payload(token)
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)):
        return False
    return float(exp) <= time.time() + skew_seconds


def proxy_url(config: CheckerConfig) -> str:
    address = config.proxy_address.strip()
    if not address:
        return ""
    if "://" not in address:
        raise RuntimeError(
            "代理地址需要带前缀，例如 http://127.0.0.1:7890 或 socks5://127.0.0.1:7890；留空表示不使用代理"
        )
    scheme = address.split("://", 1)[0].lower()
    if scheme not in SUPPORTED_PROXY_SCHEMES:
        supported = "、".join(f"{item}://" for item in sorted(SUPPORTED_PROXY_SCHEMES))
        raise RuntimeError(f"不支持的代理前缀：{scheme}://。支持：{supported}")
    return address


def request_proxies(config: CheckerConfig) -> dict[str, str] | None:
    url = proxy_url(config)
    if not url:
        return None
    return {"http": url, "https": url}


def ensure_proxy_supported(config: CheckerConfig) -> None:
    url = proxy_url(config).lower()
    if not url.startswith(("socks5://", "socks5h://")):
        return
    try:
        import socks  # noqa: F401
    except ImportError as exc:
        raise RuntimeError(
            "当前环境缺少 SOCKS 代理依赖 PySocks。请运行：python -m pip install -r requirements.txt"
        ) from exc


def short_body(text: str, limit: int = 300) -> str:
    compact = " ".join((text or "").split())
    if len(compact) > limit:
        return compact[:limit] + "..."
    return compact


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_json_atomic(path: Path, data: Any) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp, path)


def sanitize_filename(value: str, fallback: str = "account") -> str:
    text = (value or fallback).strip() or fallback
    bad = '<>:"/\\|?*'
    for char in bad:
        text = text.replace(char, "_")
    text = "".join(ch for ch in text if ord(ch) >= 32).strip(". ")
    return text[:160] or fallback


def iso_from_timestamp(timestamp: int | None) -> str:
    if timestamp is None:
        return ""
    return (
        dt.datetime.fromtimestamp(int(timestamp), dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def build_cpa_data(auth: AuthInfo, last_refresh: str = "") -> dict[str, Any]:
    return {
        "type": "codex",
        "email": auth.email,
        "name": auth.name or auth.email,
        "account_id": auth.account_id,
        "chatgpt_account_id": auth.account_id,
        "chatgpt_plan_type": auth.plan_type,
        "plan_type": auth.plan_type,
        "disabled": False,
        "expired": iso_from_timestamp(auth.expires_at),
        "id_token": auth.id_token,
        "access_token": auth.access_token,
        "refresh_token": auth.refresh_token,
        "last_refresh": last_refresh or iso_now(),
    }


def build_codex_cli_data(auth: AuthInfo, last_refresh: str = "") -> dict[str, Any]:
    return {
        "auth_mode": "chatgpt",
        "OPENAI_API_KEY": None,
        "tokens": {
            "id_token": auth.id_token,
            "access_token": auth.access_token,
            "refresh_token": auth.refresh_token,
            "account_id": auth.account_id,
        },
        "last_refresh": last_refresh or iso_now(),
    }


def build_sub2api_data(auth: AuthInfo) -> dict[str, Any]:
    expires_at = auth.expires_at or 0
    expires_in = max(0, int(expires_at - time.time())) if expires_at else 0
    name = auth.name or auth.email or auth.account_id or "account"
    return {
        "proxies": [],
        "accounts": [
            {
                "name": name,
                "platform": "openai",
                "type": "oauth",
                "credentials": {
                    "access_token": auth.access_token,
                    "chatgpt_account_id": auth.account_id,
                    "chatgpt_user_id": auth.chatgpt_user_id,
                    "client_id": auth.client_id or CLIENT_ID,
                    "email": auth.email,
                    "expires_at": expires_at,
                    "expires_in": expires_in,
                    "model_mapping": {},
                    "organization_id": auth.account_id,
                    "refresh_token": auth.refresh_token,
                },
                "extra": {},
                "concurrency": 10,
                "priority": 1,
                "rate_multiplier": 1,
                "auto_pause_on_expired": True,
            }
        ],
    }


def build_format_data(target_format: str, auth: AuthInfo, root: dict[str, Any]) -> dict[str, Any]:
    last_refresh = str(root.get("last_refresh") or iso_now())
    if target_format == FORMAT_CPA:
        return build_cpa_data(auth, last_refresh)
    if target_format == FORMAT_CODEX_CLI:
        return build_codex_cli_data(auth, last_refresh)
    if target_format == FORMAT_SUB2API:
        return build_sub2api_data(auth)
    raise ValueError(f"不支持的输出格式：{target_format}")


def conversion_suffix(target_format: str) -> str:
    if target_format == FORMAT_CPA:
        return "cpa"
    if target_format == FORMAT_CODEX_CLI:
        return "codex_auth"
    if target_format == FORMAT_SUB2API:
        return "sub2api"
    return target_format


def merge_refreshed_tokens(data: dict[str, Any], auth: AuthInfo, refreshed: dict[str, Any]) -> AuthInfo:
    container = auth.token_container or data
    for key in ("access_token", "refresh_token", "id_token"):
        value = refreshed.get(key)
        if isinstance(value, str) and value:
            container[key] = value

    expires_in = refreshed.get("expires_in")
    if isinstance(expires_in, (int, float)):
        expires_at = utc_now() + dt.timedelta(seconds=float(expires_in))
        if auth.source_format == FORMAT_SUB2API:
            container["expires_in"] = int(expires_in)
            container["expires_at"] = int(expires_at.timestamp())
        else:
            data["expired"] = expires_at.isoformat().replace("+00:00", "Z")
    if auth.source_format == FORMAT_SUB2API:
        account = _sub2api_account(data)
        if account is not None:
            account["updated_at"] = iso_now()
    else:
        data["last_refresh"] = iso_now()

    updated = extract_auth_info(data)
    if auth.source_format != FORMAT_SUB2API and updated.account_id and not data.get("account_id"):
        data["account_id"] = updated.account_id
    if auth.source_format != FORMAT_SUB2API and updated.email and not data.get("email"):
        data["email"] = updated.email
    return extract_auth_info(data)


def rename_to_xjson(path: Path) -> Path:
    target = path.with_suffix(".xjson")
    if target.exists():
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        target = path.with_name(f"{path.stem}.invalid-{stamp}.xjson")
    path.rename(target)
    return target


def summarize_window(name: str, window: Any) -> str:
    if not isinstance(window, dict):
        return ""
    used = window.get("used_percent")
    if used is None:
        used = window.get("usage_percent")
    if isinstance(used, (int, float)):
        used_text = f"{used:.1f}".rstrip("0").rstrip(".") + "%"
    else:
        used_text = ""

    reset = window.get("reset_at") or window.get("resets_at") or window.get("resetAt")
    reset_text = ""
    if isinstance(reset, (int, float)):
        reset_text = dt.datetime.fromtimestamp(float(reset), dt.timezone.utc).astimezone().strftime("%m-%d %H:%M")
    elif isinstance(reset, str) and reset.strip():
        reset_text = reset.strip()

    if used_text and reset_text:
        return f"{name} {used_text} reset {reset_text}"
    if used_text:
        return f"{name} {used_text}"
    if reset_text:
        return f"{name} reset {reset_text}"
    return ""


def summarize_usage(data: Any) -> str:
    if not isinstance(data, dict):
        return "quota OK"
    rate_limit = data.get("rate_limit") or data.get("rateLimits") or {}
    if not isinstance(rate_limit, dict):
        return "quota OK"

    primary = rate_limit.get("primary_window") or rate_limit.get("primary")
    secondary = rate_limit.get("secondary_window") or rate_limit.get("secondary")
    parts = [
        item
        for item in (
            summarize_window("5h", primary),
            summarize_window("7d", secondary),
        )
        if item
    ]

    credits = data.get("credits") or data.get("credit_balance") or rate_limit.get("credits")
    if isinstance(credits, (int, float, str)):
        parts.append(f"credits {credits}")

    return " | ".join(parts) if parts else "quota OK"


class QuotaChecker:
    def __init__(self, config: CheckerConfig, conversion_dir: Path | None = None):
        require_requests()
        self.config = config
        self.target_format = normalize_output_format(config.output_format)
        self.conversion_dir = conversion_dir
        self.conversion_lock = threading.Lock()

    def _append_note(self, message: str, note: str) -> str:
        if not note:
            return message
        return f"{message}; {note}" if message else note

    def _unique_output_path(self, path: Path, auth: AuthInfo) -> Path:
        if self.conversion_dir is None:
            raise RuntimeError("未设置转换输出目录")
        suffix = conversion_suffix(self.target_format)
        account_part = auth.account_id.split("-", 1)[0] if auth.account_id else ""
        base_parts = [path.stem]
        if account_part and account_part not in path.stem:
            base_parts.append(account_part)
        base_parts.append(suffix)
        base = sanitize_filename("_".join(base_parts))
        candidate = self.conversion_dir / f"{base}.json"
        if not candidate.exists():
            return candidate
        for index in range(1, 10000):
            candidate = self.conversion_dir / f"{base}-{index}.json"
            if not candidate.exists():
                return candidate
        raise RuntimeError("无法生成唯一的转换文件名")

    def _maybe_convert(self, root: dict[str, Any], path: Path, auth: AuthInfo, result: CheckResult) -> str:
        if self.target_format == FORMAT_NONE or self.conversion_dir is None:
            return ""
        if not auth.access_token:
            return "转换跳过：缺少 access_token"
        try:
            converted = build_format_data(self.target_format, auth, root)
            with self.conversion_lock:
                output = self._unique_output_path(path, auth)
                write_json_atomic(output, converted)
            result.converted_to = format_label(self.target_format)
            result.converted_path = str(output)
            return f"已转换为 {format_label(self.target_format)}：{output.name}"
        except Exception as exc:
            return f"转换失败：{exc}"

    def refresh_access_token(self, refresh_token: str) -> dict[str, Any]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Origin": "https://chatgpt.com",
            "User-Agent": "Mozilla/5.0",
        }
        payload = {
            "client_id": CLIENT_ID,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        }
        resp = requests.post(
            self.config.token_url,
            headers=headers,
            json=payload,
            proxies=request_proxies(self.config),
            timeout=self.config.timeout,
        )
        if resp.status_code != 200:
            raise CheckError(
                f"刷新 token 失败 HTTP {resp.status_code}: {short_body(resp.text)}",
                http_status=resp.status_code,
            )
        try:
            data = resp.json()
        except ValueError as exc:
            raise CheckError("刷新 token 返回的不是 JSON") from exc
        if not isinstance(data, dict) or not data.get("access_token"):
            raise CheckError("刷新 token 成功但没有 access_token")
        return data

    def fetch_usage(self, access_token: str, account_id: str) -> tuple[dict[str, Any], int]:
        headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": self.config.user_agent,
            "OpenAI-Beta": "codex-1",
        }
        if account_id:
            headers["ChatGPT-Account-Id"] = account_id

        resp = requests.get(
            self.config.usage_url,
            headers=headers,
            proxies=request_proxies(self.config),
            timeout=self.config.timeout,
        )
        status = resp.status_code
        if status != 200:
            raise CheckError(
                f"额度查询失败 HTTP {status}: {short_body(resp.text)}",
                http_status=status,
            )
        try:
            data = resp.json()
        except ValueError as exc:
            raise CheckError("额度接口返回 200，但内容不是 JSON", http_status=status) from exc
        if not isinstance(data, dict):
            raise CheckError("额度接口返回 200，但 JSON 不是对象", http_status=status)
        return data, status

    def _try_usage_candidates(self, auth: AuthInfo) -> tuple[dict[str, Any], int, str]:
        candidates = auth.account_ids[:] or [""]
        last_error: CheckError | None = None
        for account_id in candidates:
            try:
                data, status = self.fetch_usage(auth.access_token, account_id)
                return data, status, account_id
            except CheckError as exc:
                last_error = exc
                if exc.http_status not in {401, 403}:
                    break
        if last_error is None:
            raise CheckError("没有可用的 account_id")
        raise last_error

    def check_file(self, path: Path) -> CheckResult:
        try:
            root = load_json(path)
        except Exception as exc:
            result = CheckResult(
                path=str(path),
                file=path.name,
                status="check_failed",
                message=f"JSON 读取失败: {exc}",
            )
            self._maybe_rename(path, result, check_failed=True)
            return result

        if isinstance(root, list):
            result = CheckResult(
                path=str(path),
                file=path.name,
                status="check_failed",
                message="当前工具按单账号 CLIProxyAPI JSON 检测；该文件是数组",
            )
            self._maybe_rename(path, result, check_failed=True)
            return result
        if not isinstance(root, dict):
            result = CheckResult(
                path=str(path),
                file=path.name,
                status="check_failed",
                message="JSON 根节点不是对象",
            )
            self._maybe_rename(path, result, check_failed=True)
            return result

        auth = extract_auth_info(root)
        result = CheckResult(
            path=str(path),
            file=path.name,
            status="checking",
            source_format=auth.source_format,
            email=auth.email,
            account_id=auth.account_id,
        )

        if not auth.access_token:
            result.status = "invalid"
            result.message = "缺少 access_token"
            self._maybe_rename(path, result, check_failed=False)
            return result

        refreshed = False
        try:
            if auth.refresh_token and token_expired_or_soon(auth.access_token):
                refreshed_data = self.refresh_access_token(auth.refresh_token)
                auth = merge_refreshed_tokens(root, auth, refreshed_data)
                refreshed = True

            try:
                usage, http_status, used_account_id = self._try_usage_candidates(auth)
            except CheckError as exc:
                if exc.http_status == 401 and auth.refresh_token and not refreshed:
                    refreshed_data = self.refresh_access_token(auth.refresh_token)
                    auth = merge_refreshed_tokens(root, auth, refreshed_data)
                    refreshed = True
                    usage, http_status, used_account_id = self._try_usage_candidates(auth)
                else:
                    raise

            if refreshed and self.config.write_refreshed_tokens:
                write_json_atomic(path, root)

            conversion_note = self._maybe_convert(root, path, auth, result)
            result.status = "valid"
            result.http_status = http_status
            result.refreshed = refreshed
            result.email = auth.email
            result.account_id = used_account_id or auth.account_id
            result.quota = summarize_usage(usage)
            result.message = self._append_note("有效", conversion_note)
            return result

        except CheckError as exc:
            result.http_status = exc.http_status
            result.refreshed = refreshed
            conversion_note = self._maybe_convert(root, path, auth, result)
            if exc.http_status in {400, 401, 403}:
                result.status = "invalid"
                result.message = self._append_note(str(exc), conversion_note)
                if root and self.config.write_refreshed_tokens:
                    try:
                        write_json_atomic(path, root)
                    except Exception:
                        pass
                self._maybe_rename(path, result, check_failed=False)
            else:
                result.status = "check_failed"
                result.message = self._append_note(str(exc), conversion_note)
                self._maybe_rename(path, result, check_failed=True)
            return result
        except Exception as exc:
            conversion_note = self._maybe_convert(root, path, auth, result)
            result.status = "check_failed"
            result.message = self._append_note(str(exc), conversion_note)
            self._maybe_rename(path, result, check_failed=True)
            return result

    def _maybe_rename(self, path: Path, result: CheckResult, *, check_failed: bool) -> None:
        should_rename = self.config.rename_invalid and (
            not check_failed or self.config.rename_check_failed
        )
        if not should_rename or path.suffix.lower() != ".json" or not path.exists():
            return
        try:
            target = rename_to_xjson(path)
            result.renamed_to = str(target)
            result.message = f"{result.message}; 已改名为 {target.name}"
        except Exception as exc:
            result.message = f"{result.message}; 改名失败: {exc}"


def discover_json_files(folder: Path, recursive: bool) -> list[Path]:
    suffixes = {".json", ".xjson"}
    if recursive:
        paths = [p for p in folder.rglob("*") if p.is_file() and p.suffix.lower() in suffixes]
    else:
        paths = [p for p in folder.iterdir() if p.is_file() and p.suffix.lower() in suffixes]
    return sorted(paths, key=lambda p: str(p).lower())


def run_batch(
    config: CheckerConfig,
    *,
    stop_event: threading.Event | None = None,
    on_log: Callable[[str], None] | None = None,
    on_result: Callable[[CheckResult], None] | None = None,
) -> list[CheckResult]:
    folder = Path(config.folder).expanduser().resolve()
    ensure_proxy_supported(config)
    paths = discover_json_files(folder, config.recursive)
    if on_log:
        on_log(f"发现 {len(paths)} 个 .json/.xjson 文件")

    results: list[CheckResult] = []
    if not paths:
        return results

    conversion_dir: Path | None = None
    target_format = normalize_output_format(config.output_format)
    if target_format != FORMAT_NONE:
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        conversion_dir = folder / f"converted_{target_format}_{stamp}"
        conversion_dir.mkdir(parents=True, exist_ok=True)
        if on_log:
            on_log(f"转换输出目录：{conversion_dir}")

    checker = QuotaChecker(config, conversion_dir)
    workers = max(1, min(int(config.workers), 32))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {}
        for path in paths:
            if stop_event and stop_event.is_set():
                break
            futures[executor.submit(checker.check_file, path)] = path

        for future in concurrent.futures.as_completed(futures):
            if stop_event and stop_event.is_set():
                break
            path = futures[future]
            try:
                result = future.result()
            except Exception as exc:
                result = CheckResult(
                    path=str(path),
                    file=path.name,
                    status="check_failed",
                    message=f"未捕获错误: {exc}",
                )
            results.append(result)
            if on_result:
                on_result(result)
    return results


def write_results_csv(results: list[CheckResult]) -> Path:
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    output = app_dir() / f"cpa_check_results_{stamp}.csv"
    fields = [
        "file",
        "status",
        "source_format",
        "email",
        "account_id",
        "quota",
        "http_status",
        "refreshed",
        "message",
        "renamed_to",
        "converted_to",
        "converted_path",
        "path",
    ]
    with output.open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for result in results:
            writer.writerow(dataclasses.asdict(result))
    return output


def load_config() -> CheckerConfig:
    if not CONFIG_PATH.exists():
        return CheckerConfig(folder=str(Path.cwd()))
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return CheckerConfig(folder=str(Path.cwd()))
        proxy_address = data.get("proxy_address")
        proxy_type = data.get("proxy_type")
        if isinstance(proxy_type, str) and proxy_type.lower() == "none":
            data["proxy_address"] = ""
            proxy_address = ""
        if (
            isinstance(proxy_address, str)
            and proxy_address.strip()
            and "://" not in proxy_address
            and isinstance(proxy_type, str)
            and proxy_type.lower() in SUPPORTED_PROXY_SCHEMES
        ):
            data["proxy_address"] = f"{proxy_type.lower()}://{proxy_address.strip()}"
        allowed = {field.name for field in dataclasses.fields(CheckerConfig)}
        kwargs = {key: value for key, value in data.items() if key in allowed}
        if "output_format" in kwargs:
            kwargs["output_format"] = normalize_output_format(str(kwargs["output_format"]))
        return CheckerConfig(**kwargs)
    except Exception:
        return CheckerConfig(folder=str(Path.cwd()))


def save_config(config: CheckerConfig) -> None:
    CONFIG_PATH.write_text(
        json.dumps(dataclasses.asdict(config), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def launch_gui() -> int:
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, scrolledtext, ttk
    except ImportError as exc:
        print(f"无法启动图形界面: {exc}", file=sys.stderr)
        return 2

    try:
        require_requests()
    except Exception as exc:
        messagebox.showerror("缺少依赖", str(exc))
        return 2

    class App(tk.Tk):
        def __init__(self) -> None:
            super().__init__()
            self.title("CPA JSON 额度批量检测")
            self.geometry("1160x760")
            self.minsize(1000, 680)

            self.config_data = load_config()
            self.stop_event = threading.Event()
            self.worker_thread: threading.Thread | None = None
            self.events: queue.Queue[Any] = queue.Queue()
            self.results_by_item: dict[str, CheckResult] = {}

            self.folder_var = tk.StringVar(value=self.config_data.folder)
            self.proxy_placeholder = "留空不使用代理，例如 socks5://127.0.0.1:7890 或 http://127.0.0.1:7890"
            self.proxy_placeholder_active = False
            self.proxy_address_var = tk.StringVar(value=self.config_data.proxy_address)
            self.output_format_var = tk.StringVar(
                value=format_label(normalize_output_format(self.config_data.output_format))
            )
            self.timeout_var = tk.DoubleVar(value=self.config_data.timeout)
            self.workers_var = tk.IntVar(value=self.config_data.workers)
            self.recursive_var = tk.BooleanVar(value=self.config_data.recursive)
            self.rename_invalid_var = tk.BooleanVar(value=self.config_data.rename_invalid)
            self.rename_failed_var = tk.BooleanVar(value=self.config_data.rename_check_failed)
            self.write_refresh_var = tk.BooleanVar(value=self.config_data.write_refreshed_tokens)
            self.status_var = tk.StringVar(value="就绪")

            self._build_ui(ttk, filedialog, scrolledtext)
            self.apply_proxy_placeholder()

        def _build_ui(self, ttk: Any, filedialog: Any, scrolledtext: Any) -> None:
            root = ttk.Frame(self, padding=12)
            root.pack(fill="both", expand=True)
            root.columnconfigure(0, weight=1)
            root.rowconfigure(2, weight=4)
            root.rowconfigure(3, weight=2)
            root.rowconfigure(5, weight=1)

            file_frame = ttk.LabelFrame(root, text="文件")
            file_frame.grid(row=0, column=0, sticky="ew", pady=(0, 10))
            file_frame.columnconfigure(1, weight=1)
            ttk.Label(file_frame, text="目录").grid(row=0, column=0, padx=8, pady=8, sticky="w")
            ttk.Entry(file_frame, textvariable=self.folder_var).grid(row=0, column=1, padx=8, pady=8, sticky="ew")
            ttk.Button(file_frame, text="浏览", command=self.choose_folder).grid(row=0, column=2, padx=8, pady=8)
            ttk.Button(file_frame, text="打开", command=self.open_folder).grid(row=0, column=3, padx=8, pady=8)

            option_frame = ttk.LabelFrame(root, text="配置")
            option_frame.grid(row=1, column=0, sticky="ew", pady=(0, 10))
            for i in range(8):
                option_frame.columnconfigure(i, weight=1 if i in {1, 3, 7} else 0)

            ttk.Label(option_frame, text="代理地址").grid(row=0, column=0, padx=6, pady=8, sticky="w")
            self.proxy_entry = tk.Entry(option_frame, textvariable=self.proxy_address_var)
            self.proxy_entry.grid(row=0, column=1, columnspan=4, padx=6, pady=8, sticky="ew")
            self.proxy_entry.bind("<FocusIn>", self.clear_proxy_placeholder)
            self.proxy_entry.bind("<FocusOut>", self.apply_proxy_placeholder)
            ttk.Label(option_frame, text="超时(秒)").grid(row=0, column=5, padx=6, pady=8, sticky="w")
            ttk.Spinbox(option_frame, textvariable=self.timeout_var, from_=3, to=120, increment=1, width=8).grid(row=0, column=6, padx=6, pady=8, sticky="w")

            ttk.Label(option_frame, text="并发").grid(row=1, column=0, padx=6, pady=8, sticky="w")
            ttk.Spinbox(option_frame, textvariable=self.workers_var, from_=1, to=32, width=8).grid(row=1, column=1, padx=6, pady=8, sticky="w")
            ttk.Label(option_frame, text="输出格式").grid(row=1, column=2, padx=6, pady=8, sticky="w")
            output_box = ttk.Combobox(
                option_frame,
                textvariable=self.output_format_var,
                values=(
                    FORMAT_LABELS[FORMAT_NONE],
                    FORMAT_LABELS[FORMAT_CPA],
                    FORMAT_LABELS[FORMAT_CODEX_CLI],
                    FORMAT_LABELS[FORMAT_SUB2API],
                ),
                state="readonly",
                width=16,
            )
            output_box.grid(row=1, column=3, padx=6, pady=8, sticky="w")
            ttk.Checkbutton(option_frame, text="递归子目录", variable=self.recursive_var).grid(row=1, column=4, padx=6, pady=8, sticky="w")
            ttk.Checkbutton(option_frame, text="无效账号改为 .xjson", variable=self.rename_invalid_var).grid(row=1, column=5, padx=6, pady=8, sticky="w")
            ttk.Checkbutton(option_frame, text="网络/代理失败也改名", variable=self.rename_failed_var).grid(row=1, column=6, padx=6, pady=8, sticky="w")
            ttk.Checkbutton(option_frame, text="刷新 token 后写回", variable=self.write_refresh_var).grid(row=1, column=7, padx=6, pady=8, sticky="w")

            action_frame = ttk.Frame(root)
            action_frame.grid(row=4, column=0, sticky="ew", pady=(10, 10))
            action_frame.columnconfigure(4, weight=1)
            self.start_btn = ttk.Button(action_frame, text="开始检测", command=self.start_check)
            self.start_btn.grid(row=0, column=0, padx=(0, 8))
            self.stop_btn = ttk.Button(action_frame, text="停止", command=self.stop_check, state="disabled")
            self.stop_btn.grid(row=0, column=1, padx=8)
            ttk.Button(action_frame, text="保存配置", command=self.save_current_config).grid(row=0, column=2, padx=8)
            ttk.Label(action_frame, textvariable=self.status_var).grid(row=0, column=4, sticky="e")

            table_frame = ttk.Frame(root)
            table_frame.grid(row=2, column=0, sticky="nsew")
            table_frame.rowconfigure(0, weight=1)
            table_frame.columnconfigure(0, weight=1)

            columns = ("status", "format", "file", "email", "account", "quota", "message")
            self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=12)
            self.tree.grid(row=0, column=0, sticky="nsew")
            tree_y = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
            tree_y.grid(row=0, column=1, sticky="ns")
            tree_x = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
            tree_x.grid(row=1, column=0, sticky="ew")
            self.tree.configure(yscrollcommand=tree_y.set, xscrollcommand=tree_x.set)
            self.tree.heading("status", text="状态")
            self.tree.heading("format", text="格式")
            self.tree.heading("file", text="文件")
            self.tree.heading("email", text="邮箱")
            self.tree.heading("account", text="Account ID")
            self.tree.heading("quota", text="额度")
            self.tree.heading("message", text="信息")
            self.tree.column("status", width=72, stretch=False)
            self.tree.column("format", width=92, stretch=False)
            self.tree.column("file", width=210)
            self.tree.column("email", width=180)
            self.tree.column("account", width=130)
            self.tree.column("quota", width=330)
            self.tree.column("message", width=360, minwidth=220, stretch=True)
            self.tree.bind("<<TreeviewSelect>>", self.show_selected_result)
            self.tree.tag_configure("valid", foreground="#0a6b33")
            self.tree.tag_configure("invalid", foreground="#9b1c1c")
            self.tree.tag_configure("check_failed", foreground="#8a5a00")

            detail_frame = ttk.LabelFrame(root, text="选中账号详情")
            detail_frame.grid(row=3, column=0, sticky="nsew", pady=(8, 0))
            detail_frame.rowconfigure(0, weight=1)
            detail_frame.columnconfigure(0, weight=1)
            self.detail_text = scrolledtext.ScrolledText(detail_frame, height=8, wrap="word")
            self.detail_text.grid(row=0, column=0, sticky="nsew", padx=8, pady=8)
            self.detail_text.configure(state="disabled")

            log_frame = ttk.LabelFrame(root, text="日志")
            log_frame.grid(row=5, column=0, sticky="nsew")
            log_frame.rowconfigure(0, weight=1)
            log_frame.columnconfigure(0, weight=1)
            self.log_text = scrolledtext.ScrolledText(log_frame, height=6, wrap="word")
            self.log_text.grid(row=0, column=0, sticky="nsew", padx=8, pady=8)

        def clear_proxy_placeholder(self, _event: Any = None) -> None:
            if self.proxy_placeholder_active:
                self.proxy_address_var.set("")
                self.proxy_placeholder_active = False
                self.proxy_entry.configure(fg="black")

        def apply_proxy_placeholder(self, _event: Any = None) -> None:
            if not self.proxy_address_var.get().strip():
                self.proxy_placeholder_active = True
                self.proxy_address_var.set(self.proxy_placeholder)
                self.proxy_entry.configure(fg="#777777")

        def proxy_address_value(self) -> str:
            value = self.proxy_address_var.get().strip()
            if self.proxy_placeholder_active and value == self.proxy_placeholder:
                return ""
            return value

        def current_config(self) -> CheckerConfig:
            return CheckerConfig(
                folder=self.folder_var.get().strip() or ".",
                proxy_address=self.proxy_address_value(),
                output_format=normalize_output_format(
                    FORMAT_VALUES_BY_LABEL.get(self.output_format_var.get(), FORMAT_NONE)
                ),
                timeout=float(self.timeout_var.get()),
                workers=int(self.workers_var.get()),
                recursive=bool(self.recursive_var.get()),
                rename_invalid=bool(self.rename_invalid_var.get()),
                rename_check_failed=bool(self.rename_failed_var.get()),
                write_refreshed_tokens=bool(self.write_refresh_var.get()),
                usage_url=self.config_data.usage_url or USAGE_URL,
                token_url=self.config_data.token_url or TOKEN_URL,
                user_agent=self.config_data.user_agent or DEFAULT_UA,
            )

        def choose_folder(self) -> None:
            selected = filedialog.askdirectory(initialdir=self.folder_var.get() or os.getcwd())
            if selected:
                self.folder_var.set(selected)

        def open_folder(self) -> None:
            folder = Path(self.folder_var.get() or ".").expanduser().resolve()
            if folder.exists():
                os.startfile(str(folder))

        def save_current_config(self) -> None:
            config = self.current_config()
            save_config(config)
            self.config_data = config
            self.log(f"配置已保存到 {CONFIG_PATH}")

        def log(self, message: str) -> None:
            stamp = dt.datetime.now().strftime("%H:%M:%S")
            self.log_text.insert("end", f"[{stamp}] {message}\n")
            self.log_text.see("end")

        def set_detail(self, text: str) -> None:
            self.detail_text.configure(state="normal")
            self.detail_text.delete("1.0", "end")
            self.detail_text.insert("1.0", text)
            self.detail_text.configure(state="disabled")

        def format_result_detail(self, result: CheckResult, status_label: str) -> str:
            lines = [
                f"状态：{status_label}",
                f"识别格式：{format_label(result.source_format)}",
                f"文件：{result.file}",
            ]
            if result.email:
                lines.append(f"邮箱：{result.email}")
            if result.account_id:
                lines.append(f"Account ID：{result.account_id}")
            if result.quota:
                lines.append(f"额度：{result.quota}")
            if result.http_status is not None:
                lines.append(f"HTTP 状态：{result.http_status}")
            if result.refreshed:
                lines.append("已刷新 token：是")
            if result.renamed_to:
                lines.append(f"改名为：{result.renamed_to}")
            if result.converted_to:
                lines.append(f"转换为：{result.converted_to}")
            if result.converted_path:
                lines.append(f"转换文件：{result.converted_path}")
            lines.extend(["", "完整信息：", result.message or ""])
            return "\n".join(lines)

        def show_selected_result(self, _event: Any = None) -> None:
            selected = self.tree.selection()
            if not selected:
                return
            item_id = selected[0]
            result = self.results_by_item.get(item_id)
            if not result:
                return
            status_label = {
                "valid": "有效",
                "invalid": "无效",
                "check_failed": "检测失败",
            }.get(result.status, result.status)
            self.set_detail(self.format_result_detail(result, status_label))

        def start_check(self) -> None:
            config = self.current_config()
            folder = Path(config.folder).expanduser().resolve()
            if not folder.exists() or not folder.is_dir():
                messagebox.showerror("目录错误", f"目录不存在：{folder}")
                return
            try:
                active_proxy = proxy_url(config)
            except Exception as exc:
                messagebox.showerror("代理配置错误", str(exc))
                return
            save_config(config)
            self.config_data = config
            self.stop_event.clear()
            self.results_by_item.clear()
            self.set_detail("")
            for item in self.tree.get_children():
                self.tree.delete(item)
            self.log(f"开始检测：{folder}")
            if active_proxy:
                self.log(f"使用代理：{active_proxy}")
            else:
                self.log("未使用代理")
            if config.output_format != FORMAT_NONE:
                self.log(f"输出格式：{format_label(config.output_format)}")
            else:
                self.log("输出格式：不改变")
            self.status_var.set("检测中")
            self.start_btn.configure(state="disabled")
            self.stop_btn.configure(state="normal")

            def worker() -> None:
                try:
                    results = run_batch(
                        config,
                        stop_event=self.stop_event,
                        on_log=lambda msg: self.events.put(("log", msg)),
                        on_result=lambda res: self.events.put(("result", res)),
                    )
                    csv_path = write_results_csv(results)
                    self.events.put(("done", results, csv_path))
                except Exception as exc:
                    self.events.put(("error", exc))

            self.worker_thread = threading.Thread(target=worker, daemon=True)
            self.worker_thread.start()
            self.after(100, self.poll_events)

        def stop_check(self) -> None:
            self.stop_event.set()
            self.log("已请求停止，正在等待当前请求返回")

        def poll_events(self) -> None:
            try:
                while True:
                    kind, *payload = self.events.get_nowait()
                    if kind == "log":
                        self.log(payload[0])
                    elif kind == "result":
                        self.add_result(payload[0])
                    elif kind == "done":
                        results, csv_path = payload
                        self.finish_run(results, csv_path)
                    elif kind == "error":
                        self.finish_error(payload[0])
            except queue.Empty:
                pass
            if self.worker_thread and self.worker_thread.is_alive():
                self.after(100, self.poll_events)

        def add_result(self, result: CheckResult) -> None:
            status_label = {
                "valid": "有效",
                "invalid": "无效",
                "check_failed": "检测失败",
            }.get(result.status, result.status)
            item_id = self.tree.insert(
                "",
                "end",
                values=(
                    status_label,
                    format_label(result.source_format),
                    result.file,
                    result.email,
                    result.account_id,
                    result.quota,
                    short_body(result.message, 180),
                ),
                tags=(result.status,),
            )
            self.results_by_item[item_id] = result
            if result.status != "valid" or not self.tree.selection():
                self.tree.selection_set(item_id)
                self.tree.focus(item_id)
                self.show_selected_result()
            self.log(f"{status_label}: {result.file} {result.quota or result.message}")

        def finish_run(self, results: list[CheckResult], csv_path: Path) -> None:
            valid = sum(1 for item in results if item.status == "valid")
            invalid = sum(1 for item in results if item.status == "invalid")
            failed = sum(1 for item in results if item.status == "check_failed")
            converted = sum(1 for item in results if item.converted_path)
            suffix = f"，转换 {converted}" if converted else ""
            self.status_var.set(f"完成：有效 {valid}，无效 {invalid}，失败 {failed}{suffix}")
            self.log(f"检测完成，结果已保存：{csv_path}")
            self.start_btn.configure(state="normal")
            self.stop_btn.configure(state="disabled")

        def finish_error(self, exc: Exception) -> None:
            self.status_var.set("出错")
            self.log(f"运行出错：{exc}")
            self.start_btn.configure(state="normal")
            self.stop_btn.configure(state="disabled")
            messagebox.showerror("运行出错", str(exc))

    app = App()
    app.mainloop()
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="批量检测 CLIProxyAPI/Codex JSON 账号额度")
    parser.add_argument("--cli", action="store_true", help="使用命令行模式；不加该参数默认启动图形界面")
    parser.add_argument("--folder", default=".", help="要扫描的目录")
    parser.add_argument("--recursive", action="store_true", help="递归扫描子目录")
    parser.add_argument("--proxy", default="", help="代理地址，留空不用代理；例如 http://127.0.0.1:7890 或 socks5://127.0.0.1:7890")
    parser.add_argument("--workers", type=int, default=24, help="并发数量")
    parser.add_argument("--timeout", type=float, default=20.0, help="请求超时秒数")
    parser.add_argument(
        "--output-format",
        choices=("none", "cpa", "codex-cli", "sub2api"),
        default="none",
        help="转换输出格式；none 表示不改变原格式",
    )
    parser.add_argument("--no-rename", action="store_true", help="不把无效账号改为 .xjson")
    parser.add_argument("--rename-check-failed", action="store_true", help="网络/代理/解析失败也改为 .xjson")
    parser.add_argument("--no-write-refresh", action="store_true", help="刷新 token 后不写回 JSON")
    return parser.parse_args(argv)


def cli_main(args: argparse.Namespace) -> int:
    config = CheckerConfig(
        folder=args.folder,
        proxy_address=args.proxy,
        output_format=normalize_output_format(args.output_format),
        timeout=args.timeout,
        workers=args.workers,
        recursive=args.recursive,
        rename_invalid=not args.no_rename,
        rename_check_failed=args.rename_check_failed,
        write_refreshed_tokens=not args.no_write_refresh,
    )
    folder = Path(config.folder).expanduser().resolve()
    if not folder.exists() or not folder.is_dir():
        print(f"目录不存在：{folder}", file=sys.stderr)
        return 2

    def log(message: str) -> None:
        print(message)

    def result_line(result: CheckResult) -> None:
        status = {"valid": "有效", "invalid": "无效", "check_failed": "检测失败"}.get(result.status, result.status)
        print(f"[{status}] {result.file} {result.quota or result.message}")

    try:
        results = run_batch(config, on_log=log, on_result=result_line)
        csv_path = write_results_csv(results)
    except Exception as exc:
        print(f"运行失败：{exc}", file=sys.stderr)
        return 1

    valid = sum(1 for item in results if item.status == "valid")
    invalid = sum(1 for item in results if item.status == "invalid")
    failed = sum(1 for item in results if item.status == "check_failed")
    converted = sum(1 for item in results if item.converted_path)
    suffix = f"，转换 {converted}" if converted else ""
    print(f"完成：有效 {valid}，无效 {invalid}，失败 {failed}{suffix}")
    print(f"结果文件：{csv_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    if args.cli:
        return cli_main(args)
    return launch_gui()


if __name__ == "__main__":
    raise SystemExit(main())
