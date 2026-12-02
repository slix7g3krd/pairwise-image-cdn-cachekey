"""图片裁剪参数与 CDN 缓存键。

覆盖六类问题与对应修法：

1. 缓存键按参数规范化  -> :func:`cdc_key_canonical`
2. 升级按版本参数      -> :func:`cdc_version_param`
3. 过期按刷新地址      -> :func:`cdc_expire_refresh`
4. 方向按元信息校正    -> :func:`cdc_exif_orient`
5. 请求按等价合并      -> :func:`cdc_equivalence_merge` / :class:`RequestCoalescer`
6. 失效按前缀清理      -> :func:`cdc_prefix_purge`

另有九个流水线入口：load / build / render / validate / metrics / audit /
fallback / determinism / replay。除 :func:`cdc_exif_orient` 的整数按 EXIF
orientation 解释外，入口在收到整数种子（测试以 ``1`` 调用）或 ``None`` 时
使用内置确定性演示数据，保证可独立运行、结果可复现。
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import random
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import quote, urlsplit, urlunsplit, parse_qsl, urlencode

__all__ = [
    # 六个核心修法
    "cdc_key_canonical",
    "cdc_version_param",
    "cdc_expire_refresh",
    "cdc_exif_orient",
    "cdc_equivalence_merge",
    "cdc_prefix_purge",
    # 流水线
    "load_cdncache",
    "build_cdncache",
    "render_cdncache",
    "validate_cdncache",
    "metrics_cdncache",
    "audit_cdncache",
    "fallback_cdncache",
    "determinism_cdncache",
    "replay_cdncache",
    # 可复用构件
    "RequestCoalescer",
    "CdnCache",
    "SignedUrlExpired",
    "ImageLoadError",
    "build_jpeg_with_orientation",
]

# ---------------------------------------------------------------------------
# 常量与通用工具
# ---------------------------------------------------------------------------

# 易失参数：签名、过期时间、令牌等不参与缓存键（刷新签名后仍是同一张图）。
VOLATILE_PARAMS = frozenset(
    {"sign", "signature", "sig", "expires", "expire", "exp", "token", "auth", "key"}
)
# 同义参数归一到标准名，避免 w / width 这类写法差异产生不同键。
PARAM_ALIASES = {
    "width": "w",
    "height": "h",
    "quality": "q",
    "format": "f",
    "crop": "c",
}
VERSION_PARAM = "v"
DEFAULT_SECRET = "cdn-cache-key-demo-secret"
DEFAULT_TTL = 3600
# 整数 1 在所有流水线入口中统一表示“使用内置演示数据”的种子。
DEMO_SEED = 1
# 固定参考时钟，演示数据与测试结果不随真实时间漂移。
EPOCH_NOW = 1_700_000_000
PLACEHOLDER_SVG = (
    "data:image/svg+xml;charset=utf-8,"
    + quote(
        '<svg xmlns="http://www.w3.org/2000/svg" width="120" height="120">'
        '<rect width="120" height="120" fill="#e5e7eb"/>'
        '<text x="60" y="64" font-size="14" text-anchor="middle" '
        'fill="#6b7280">placeholder</text></svg>'
    )
)


class SignedUrlExpired(Exception):
    """签名地址已过期（对应线上 403/410）。"""


class ImageLoadError(Exception):
    """图片加载失败且刷新/兜底均未恢复。"""


def _now(now: float | None) -> float:
    return EPOCH_NOW if now is None else float(now)


def _is_seed(value: Any) -> bool:
    """是否为演示种子（整数 1）。布尔值不算整数种子。"""
    return isinstance(value, int) and not isinstance(value, bool) and value == DEMO_SEED


def _reject_int(value: Any, fn_name: str) -> None:
    """核心入口只接受演示种子 1，其它整数属于类型误用。"""
    if isinstance(value, int) and not isinstance(value, bool) and value != DEMO_SEED:
        raise TypeError(
            f"{fn_name} 需要 URL 字符串（或演示种子 {DEMO_SEED}），收到整数 {value!r}"
        )


def parse_image_url(url: str) -> dict[str, Any]:
    """拆分图片地址，返回 scheme / netloc / path 与有序参数列表。"""
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        raise ValueError(f"非法图片地址: {url!r}")
    return {
        "scheme": parts.scheme,
        "netloc": parts.netloc,
        "path": parts.path,
        "query": parts.query,
        "params": parse_qsl(parts.query, keep_blank_values=True),
        "fragment": parts.fragment,
    }


def build_image_url(parts: dict[str, Any], params: Iterable[tuple[str, str]]) -> str:
    query = urlencode(list(params), doseq=True)
    return urlunsplit(
        (parts["scheme"], parts["netloc"], parts["path"], query, parts.get("fragment", ""))
    )


def identity_of(url_or_parts: str | dict[str, Any]) -> str:
    """图片身份：主机 + 路径（与裁剪参数、签名、版本均无关）。"""
    parts = parse_image_url(url_or_parts) if isinstance(url_or_parts, str) else url_or_parts
    return f"{parts['netloc']}{parts['path'].lower()}"


def canonical_params(params: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    """参数规范化：去易失项、同义名归一、按 (名, 值) 排序。"""
    normalized: list[tuple[str, str]] = []
    for name, value in params:
        if name.lower() in VOLATILE_PARAMS:
            continue
        name = PARAM_ALIASES.get(name.lower(), name.lower())
        normalized.append((name, str(value)))
    return sorted(normalized, key=lambda kv: (kv[0], kv[1]))


def sign_params(
    parts: dict[str, Any],
    stable_params: list[tuple[str, str]],
    *,
    secret: str = DEFAULT_SECRET,
    expires_at: int | None = None,
    now: float | None = None,
    ttl: int = DEFAULT_TTL,
) -> tuple[str, int]:
    """对规范化后的参数做 HMAC-SHA256 签名，返回 (sign, expires)。"""
    if expires_at is None:
        expires_at = int(_now(now)) + ttl
    signed = stable_params + [("expires", str(expires_at))]
    base = identity_of(parts) + "?" + urlencode(signed)
    digest = hmac.new(secret.encode(), base.encode(), hashlib.sha256).hexdigest()[:32]
    return digest, expires_at


# ---------------------------------------------------------------------------
# 修法 1：缓存键按参数规范化
# ---------------------------------------------------------------------------

def cdc_key_canonical(url: Any = 1) -> dict[str, Any]:
    """生成规范化缓存键。

    规则：剥离签名/过期等易失参数，同义参数归一，参数排序后再拼键，
    因此参数顺序不同、签名刷新都不会产生新键；裁剪参数不同则键不同，
    小图不会再被大图覆盖。
    """
    if _is_seed(url):
        url = _demo_urls(url)["variants"][0]
    else:
        _reject_int(url, "cdc_key_canonical")
    parts = parse_image_url(url)
    canonical = canonical_params(parts["params"])
    identity = identity_of(parts)
    canonical_query = urlencode(canonical)
    key = f"{identity}?{canonical_query}"
    return {
        "url": url,
        "identity": identity,
        "canonical_params": canonical,
        "canonical_query": canonical_query,
        "key": key,
        "key_hash": hashlib.sha256(key.encode()).hexdigest(),
    }


# ---------------------------------------------------------------------------
# 修法 2：升级按版本参数
# ---------------------------------------------------------------------------

def cdc_version_param(url: Any = 1, version: int | None = None) -> dict[str, Any]:
    """通过 ``v`` 版本参数发布新裁剪算法。

    地址路径不变但版本参数变化 -> 规范化键变化 -> 客户端与 CDN 都视为新
    资源，自然绕开旧缓存；旧版本键可由前缀清理统一回收。升级同时作废旧
    签名，需要重新签发。
    """
    if _is_seed(url):
        seed = url
        url = _demo_urls(seed)["versioned"]
    else:
        _reject_int(url, "cdc_version_param")
    parts = parse_image_url(url)
    before = cdc_key_canonical(url)
    current_versions = [v for k, v in parts["params"] if k == VERSION_PARAM]
    previous = int(current_versions[-1]) if current_versions else None
    if version is None:
        version = (previous or 0) + 1

    kept = [(k, v) for k, v in parts["params"] if k != VERSION_PARAM and k not in VOLATILE_PARAMS]
    kept.append((VERSION_PARAM, str(version)))
    new_url = build_image_url(parts, kept)
    after = cdc_key_canonical(new_url)
    return {
        "url": url,
        "new_url": new_url,
        "previous_version": previous,
        "version": version,
        "key_before": before["key"],
        "key_after": after["key"],
        "changed": before["key"] != after["key"],
        "signature_invalidated": True,
    }


# ---------------------------------------------------------------------------
# 修法 3：过期按刷新地址
# ---------------------------------------------------------------------------

def _expires_at(url: str) -> int | None:
    parts = parse_image_url(url)
    for name, value in parts["params"]:
        if name.lower() in {"expires", "expire", "exp"}:
            try:
                return int(value)
            except ValueError:
                return None
    return None


def is_signed_url_expired(url: str, now: float | None = None) -> bool:
    expires = _expires_at(url)
    return expires is not None and expires <= _now(now)


def cdc_expire_refresh(
    url: Any = 1,
    signer: Callable[..., tuple[str, int]] | str | None = None,
    *,
    now: float | None = None,
    ttl: int = DEFAULT_TTL,
    force: bool = False,
) -> dict[str, Any]:
    """签名地址过期后刷新，而不是让页面出现破图。

    - 未过期且未强制刷新：原样返回，避免无谓重签造成缓存抖动；
    - 已过期：剥离旧 sign/expires，用 signer 重新签发新地址；
      signer 可以是 ``(parts, stable_params, expires_at) -> (sign, expires)``
      的回调，也可以是密钥字符串（走内置 HMAC），缺省用内置演示密钥。
    """
    if _is_seed(url):
        seed = url
        url = _demo_urls(seed)["expired"]
    else:
        _reject_int(url, "cdc_expire_refresh")
    parts = parse_image_url(url)
    expired = is_signed_url_expired(url, now=now)
    stable = canonical_params(parts["params"])
    old_expires = _expires_at(url)

    refreshed = False
    signed_url = url
    new_expires = old_expires
    new_sign = next((v for k, v in parts["params"] if k.lower() in {"sign", "signature", "sig"}), None)

    if expired or force:
        new_expires = int(_now(now)) + ttl
        if callable(signer):
            new_sign, new_expires = signer(parts, stable, new_expires)
        else:
            secret = signer if isinstance(signer, str) else DEFAULT_SECRET
            new_sign, new_expires = sign_params(
                parts, stable, secret=secret, expires_at=new_expires
            )
        params = stable + [("expires", str(new_expires)), ("sign", new_sign)]
        signed_url = build_image_url(parts, params)
        refreshed = True

    return {
        "url": url,
        "expired": expired,
        "refreshed": refreshed,
        "previous_expires": old_expires,
        "expires_at": new_expires,
        "sign": new_sign,
        "signed_url": signed_url,
        "cache_key_preserved": cdc_key_canonical(url)["key"]
        == cdc_key_canonical(signed_url)["key"],
    }


def with_expiry_retry(
    loader: Callable[[str], Any],
    signer: Callable[..., tuple[str, int]] | str | None = None,
    *,
    now: float | None = None,
    ttl: int = DEFAULT_TTL,
) -> Callable[[str], Any]:
    """包装 loader：遇到 :class:`SignedUrlExpired` 时刷新地址并重试一次。"""

    def guarded(url: str) -> Any:
        try:
            return loader(url)
        except SignedUrlExpired:
            fresh = cdc_expire_refresh(url, signer, now=now, ttl=ttl, force=True)
            return loader(fresh["signed_url"])

    return guarded


# ---------------------------------------------------------------------------
# 修法 4：方向按元信息（EXIF）校正
# ---------------------------------------------------------------------------

# EXIF orientation -> (顺时针旋转角度, 是否水平镜像)
EXIF_ORIENTATION_TRANSFORM = {
    1: (0, False),
    2: (0, True),
    3: (180, False),
    4: (0, False),   # 垂直镜像，用 flip_axis 表达
    5: (270, True),
    6: (90, False),
    7: (90, True),
    8: (270, False),
}
# 需要垂直镜像的 orientation
EXIF_VERTICAL_FLIP = {4, 5, 7}


def read_exif_orientation(data: bytes) -> int:
    """从 JPEG 字节流中解析 EXIF Orientation（无第三方依赖）。

    仅扫描 APP1/TIFF/IFD0，找不到时返回 1（即“正常方向”）。
    """
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return 1
    i = 2
    while i + 4 <= len(data):
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        i += 2
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            continue
        if i + 2 > len(data):
            break
        seg_len = int.from_bytes(data[i : i + 2], "big")
        if marker == 0xE1 and i + seg_len <= len(data):
            segment = data[i + 2 : i + seg_len]
            if segment[:6] == b"Exif\x00\x00":
                orientation = _read_tiff_orientation(segment[6:])
                if orientation is not None:
                    return orientation
        i += seg_len
    return 1


def _read_tiff_orientation(tiff: bytes) -> int | None:
    if len(tiff) < 8:
        return None
    byte_order = tiff[:2]
    if byte_order == b"II":
        endian = "little"
    elif byte_order == b"MM":
        endian = "big"
    else:
        return None
    if int.from_bytes(tiff[2:4], endian) != 42:
        return None
    ifd_offset = int.from_bytes(tiff[4:8], endian)
    if ifd_offset + 2 > len(tiff):
        return None
    count = int.from_bytes(tiff[ifd_offset : ifd_offset + 2], endian)
    entry = ifd_offset + 2
    for _ in range(count):
        if entry + 12 > len(tiff):
            break
        tag = int.from_bytes(tiff[entry : entry + 2], endian)
        if tag == 0x0112:  # Orientation
            return int.from_bytes(tiff[entry + 8 : entry + 10], endian)
        entry += 12
    return None


def build_jpeg_with_orientation(orientation: int) -> bytes:
    """构造带 EXIF Orientation 的最小 JPEG 字节流，供测试与演示使用。"""
    if orientation not in EXIF_ORIENTATION_TRANSFORM:
        raise ValueError("orientation 必须在 1..8 之间")
    # TIFF（小端）：头 8 字节 + IFD 计数 2 + 一个条目 12 + 下一 IFD 偏移 4
    tiff = bytearray()
    tiff += b"II" + (42).to_bytes(2, "little") + (8).to_bytes(4, "little")
    tiff += (1).to_bytes(2, "little")
    tiff += (0x0112).to_bytes(2, "little")  # tag
    tiff += (3).to_bytes(2, "little")        # type = SHORT
    tiff += (1).to_bytes(4, "little")        # count
    tiff += orientation.to_bytes(2, "little") + b"\x00\x00"
    tiff += (0).to_bytes(4, "little")        # next IFD offset
    app1_payload = b"Exif\x00\x00" + bytes(tiff)
    app1 = b"\xff\xe1" + (len(app1_payload) + 2).to_bytes(2, "big") + app1_payload
    return b"\xff\xd8" + app1 + b"\xff\xd9"


def cdc_exif_orient(source: Any = 1) -> dict[str, Any]:
    """按 EXIF 元信息给出方向校正方案。

    入参可以是 JPEG 字节、含 ``Orientation`` 的元信息字典、或 1..8 的整数
    （整数按 orientation 值解释，与其它入口的演示种子约定无关）；
    传入 ``None`` 使用内置横躺图（orientation=6）演示数据。
    返回旋转角度与镜像标志，``corrected=False`` 表示原图本身方向正常。
    像素级应用见 :func:`apply_orientation_to_pixels`。
    """
    # 本函数的整数入参语义是 EXIF orientation，不沿用演示种子约定；
    # 仅无参/None 时返回内置的横躺图（orientation=6）演示数据。
    if source is None:
        source = build_jpeg_with_orientation(6)
    if isinstance(source, (bytes, bytearray)):
        orientation = read_exif_orientation(bytes(source))
        source_type = "jpeg"
    elif isinstance(source, dict):
        orientation = int(source.get("Orientation", source.get("orientation", 1)))
        source_type = "metadata"
    elif isinstance(source, int) and not isinstance(source, bool):
        orientation = source
        source_type = "integer"
    else:
        orientation = int(source)
        source_type = "integer"
    if orientation not in EXIF_ORIENTATION_TRANSFORM:
        raise ValueError(f"非法 EXIF orientation: {orientation}")
    rotate, horizontal_flip = EXIF_ORIENTATION_TRANSFORM[orientation]
    return {
        "source_type": source_type,
        "orientation": orientation,
        "rotate_cw": rotate,
        "horizontal_flip": horizontal_flip,
        "vertical_flip": orientation in EXIF_VERTICAL_FLIP,
        "corrected": orientation != 1,
    }


def apply_orientation_to_pixels(
    pixels: list[list[Any]], orientation: int
) -> list[list[Any]]:
    """对二维像素矩阵施加 EXIF 校正（无第三方图像库时的参考实现）。"""
    if orientation not in EXIF_ORIENTATION_TRANSFORM:
        raise ValueError(f"非法 EXIF orientation: {orientation}")

    def rotate_cw(matrix: list[list[Any]]) -> list[list[Any]]:
        return [list(row) for row in zip(*matrix[::-1])]

    def flip_h(matrix: list[list[Any]]) -> list[list[Any]]:
        return [row[::-1] for row in matrix]

    def flip_v(matrix: list[list[Any]]) -> list[list[Any]]:
        return matrix[::-1]

    result = [list(row) for row in pixels]
    if orientation == 1:
        return result
    if orientation == 2:
        return flip_h(result)
    if orientation == 3:
        return rotate_cw(rotate_cw(result))
    if orientation == 4:
        return flip_v(result)
    if orientation == 5:  # 转置：水平镜像后顺时针 270
        return rotate_cw(rotate_cw(rotate_cw(flip_h(result))))
    if orientation == 6:
        return rotate_cw(result)
    if orientation == 7:  # 横向转置：水平镜像后顺时针 90
        return rotate_cw(flip_h(result))
    if orientation == 8:
        return rotate_cw(rotate_cw(rotate_cw(result)))
    raise ValueError(f"非法 EXIF orientation: {orientation}")


# ---------------------------------------------------------------------------
# 修法 5：请求按等价合并
# ---------------------------------------------------------------------------

@dataclass
class _Inflight:
    event: threading.Event = field(default_factory=threading.Event)
    result: Any = None
    error: BaseException | None = None


class RequestCoalescer:
    """同键并发请求合并：同一时刻只发一个真实请求，其余等待共享结果。"""

    def __init__(self, loader: Callable[[str], Any]):
        self._loader = loader
        self._lock = threading.Lock()
        self._inflight: dict[str, _Inflight] = {}
        self.stats = {"loads": 0, "merged": 0, "failed": 0}

    def get(self, url: str) -> Any:
        key = cdc_key_canonical(url)["key"]
        with self._lock:
            pending = self._inflight.get(key)
            if pending is None:
                pending = _Inflight()
                self._inflight[key] = pending
                leader = True
            else:
                leader = False
                self.stats["merged"] += 1
        # 登记完成即释放锁，加载在锁外进行，等待方才能继续登记
        if not leader:
            pending.event.wait()
            if pending.error is not None:
                raise pending.error
            return pending.result
        try:
            self.stats["loads"] += 1
            pending.result = self._loader(url)
        except BaseException as exc:  # 失败同样广播给等待方
            pending.error = exc
            self.stats["failed"] += 1
            raise
        finally:
            with self._lock:
                self._inflight.pop(key, None)
            pending.event.set()
        return pending.result


def cdc_equivalence_merge(urls: Any = 1, loader: Callable[[str], Any] | None = None) -> Any:
    """等价请求合并。

    - 传入地址列表：按规范化键分组，返回每组的代表地址与合并收益；
    - 传入 loader：返回 :class:`RequestCoalescer`，并发调用自动去重；
    - 整数种子：内置演示数据。
    """
    if loader is not None:
        return RequestCoalescer(loader)
    if _is_seed(urls):
        urls = _demo_urls(urls)["equivalent"]
    elif isinstance(urls, int) and not isinstance(urls, bool):
        _reject_int(urls, "cdc_equivalence_merge")
    groups: dict[str, list[str]] = {}
    for url in urls:
        key = cdc_key_canonical(url)["key"]
        groups.setdefault(key, []).append(url)
    merged = sum(len(members) - 1 for members in groups.values())
    return {
        "groups": [
            {"key": key, "urls": members, "canonical_url": members[0], "count": len(members)}
            for key, members in sorted(groups.items())
        ],
        "raw_requests": len(urls),
        "unique_requests": len(groups),
        "merged_requests": merged,
        "duplicate_rate": (merged / len(urls)) if urls else 0.0,
    }


# ---------------------------------------------------------------------------
# 修法 6：失效按前缀清理
# ---------------------------------------------------------------------------

def cdc_prefix_purge(cache: Any = None, prefix: str | None = None, *, wildcard: bool = False) -> dict[str, Any]:
    """按图片身份前缀清理缓存。

    缓存键形如 ``identity?canonical_query``，因此一次前缀清理即可回收同一
    图片的所有裁剪版本、旧版本与旧签名副本。``prefix`` 可传完整 URL、身份
    串；以 ``*`` 结尾或 ``wildcard=True`` 时按路径前缀模糊匹配。
    """
    if cache is None or _is_seed(cache):
        seed = cache if _is_seed(cache) else 1
        cache = build_cdncache(load_cdncache(seed))
        if prefix is None:
            prefix = _demo_urls(seed)["identity"]
    if prefix is None:
        raise ValueError("prefix 不能为空")
    if "://" in prefix or "?" in prefix:
        target = identity_of(prefix)
    else:
        target = prefix.rstrip("*")
        wildcard = wildcard or prefix.endswith("*")

    purged: list[str] = []
    for key in list(cache.keys()):
        if wildcard:
            matched = key.startswith(target)
        else:
            # 边界匹配，避免 /img/a 误伤 /img/ab
            matched = key == target or key.startswith(target + "?")
        if matched:
            purged.append(key)
            del cache[key]
    return {
        "prefix": target,
        "wildcard": wildcard,
        "purged_keys": sorted(purged),
        "purged_count": len(purged),
        "remaining_keys": sorted(cache.keys()),
        "remaining_count": len(cache),
    }


# ---------------------------------------------------------------------------
# 流水线：缓存模型
# ---------------------------------------------------------------------------

class CdnCache(dict):
    """规范化键 -> 缓存条目；额外记录构建事件与身份索引。"""

    def __init__(self) -> None:
        super().__init__()
        self.events: list[dict[str, Any]] = []
        self.identities: dict[str, set[str]] = {}
        self.created_at: float = EPOCH_NOW

    def register(self, entry: dict[str, Any]) -> bool:
        key = entry["key"]
        identity = entry["identity"]
        existed = key in self
        if existed:
            entry["duplicate_of"] = key
        self[key] = entry
        self.identities.setdefault(identity, set()).add(key)
        self.events.append(
            {"op": "store", "key": key, "identity": identity, "overwrote": existed}
        )
        return existed


def _entry_from_url(url: str, **extra: Any) -> dict[str, Any]:
    info = cdc_key_canonical(url)
    parts = parse_image_url(url)
    param_dict = dict(parts["params"])
    entry = {
        "url": url,
        "key": info["key"],
        "identity": info["identity"],
        "params": info["canonical_params"],
        "version": int(param_dict[VERSION_PARAM]) if VERSION_PARAM in param_dict else None,
        "expires_at": _expires_at(url),
        "signed": any(k.lower() in {"sign", "signature", "sig"} for k, _ in parts["params"]),
        "status": "ok",
    }
    entry.update(extra)
    return entry


def load_cdncache(source: Any = 1) -> list[dict[str, Any]]:
    """加载条目：JSON 文件/字符串、字典、URL 列表，或整数种子演示数据。"""
    if _is_seed(source) or source is None:
        # 演示数据集已经是成型条目（含弱键遗留、EXIF 未校正等审计现场）
        return [dict(entry) for entry in _demo_dataset(source or 1)]
    if isinstance(source, (str, Path)):
        text = Path(source).read_text() if Path(source).exists() else str(source)
        data = json.loads(text)
        return load_cdncache(data)
    if isinstance(source, dict):
        source = [source]
    entries: list[dict[str, Any]] = []
    for item in source:
        if isinstance(item, str):
            entries.append(_entry_from_url(item))
        elif isinstance(item, dict) and "url" in item:
            extra = {k: v for k, v in item.items() if k != "url"}
            entries.append(_entry_from_url(item["url"], **extra))
        else:
            raise ValueError(f"无法识别的缓存条目: {item!r}")
    return entries


def build_cdncache(entries: Any = 1) -> CdnCache:
    """按规范化键构建缓存，同键条目标记覆盖（复现小图被大图覆盖问题）。"""
    if _is_seed(entries) or entries is None:
        entries = load_cdncache(entries or 1)
    cache = CdnCache()
    duplicates = 0
    for entry in entries:
        if cache.register(entry):
            duplicates += 1
    cache.events.append({"op": "build_summary", "entries": len(entries), "duplicates": duplicates})
    return cache


def render_cdncache(cache: Any = 1) -> dict[str, Any]:
    """渲染缓存快照：纯文本表格、HTML 表格与汇总信息。"""
    if _is_seed(cache) or cache is None:
        cache = build_cdncache(load_cdncache(cache or 1))
    rows = [
        {
            "key": key,
            "identity": entry["identity"],
            "version": entry.get("version"),
            "signed": entry.get("signed", False),
            "expires_at": entry.get("expires_at"),
            "status": entry.get("status", "ok"),
        }
        for key, entry in sorted(cache.items())
    ]
    text_lines = ["key\tidentity\tversion\tsigned\texpires_at\tstatus"]
    for row in rows:
        text_lines.append(
            f"{row['key']}\t{row['identity']}\t{row['version']}\t"
            f"{row['signed']}\t{row['expires_at']}\t{row['status']}"
        )
    table = ["<table class=\"cdn-cache\">", "<tr><th>key</th><th>identity</th><th>version</th>"
             "<th>signed</th><th>expires</th><th>status</th></tr>"]
    for row in rows:
        table.append(
            "<tr>" + "".join(f"<td>{html.escape(str(row[col]))}</td>"
                             for col in ("key", "identity", "version", "signed",
                                         "expires_at", "status")) + "</tr>"
        )
    table.append("</table>")
    identities = set()
    for entry in cache.values():
        identities.add(entry["identity"])
    summary = {"entries": len(cache), "identities": len(identities)}
    return {"text": "\n".join(text_lines), "html": "".join(table), "rows": rows, "summary": summary}


def validate_cdncache(cache: Any = 1, *, now: float | None = None) -> dict[str, Any]:
    """校验缓存条目：地址合法、签名/过期成对、版本与尺寸参数合法。"""
    if _is_seed(cache) or cache is None:
        cache = build_cdncache(load_cdncache(cache or 1))
    current = _now(now)
    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    for key, entry in sorted(cache.items()):
        try:
            parts = parse_image_url(entry["url"])
        except ValueError as exc:
            errors.append({"key": key, "code": "bad_url", "message": str(exc)})
            continue
        if parts["scheme"] not in {"http", "https"}:
            errors.append({"key": key, "code": "bad_scheme",
                           "message": f"仅支持 http/https，实际 {parts['scheme']}"})
        names = {k.lower() for k, _ in parts["params"]}
        has_sign = bool(names & {"sign", "signature", "sig"})
        has_expires = "expires" in names or "expire" in names or "exp" in names
        if has_sign != has_expires:
            errors.append({"key": key, "code": "incomplete_signature",
                           "message": "签名与过期时间必须同时出现"})
        if entry.get("expires_at") is not None and entry["expires_at"] <= current:
            warnings.append({"key": key, "code": "expired",
                             "message": "签名地址已过期，需要 cdc_expire_refresh 刷新"})
        if entry.get("version") is not None and entry["version"] < 1:
            errors.append({"key": key, "code": "bad_version", "message": "版本号必须 >= 1"})
        for name, value in entry.get("params", []):
            if name in {"w", "h"}:
                try:
                    if int(value) <= 0:
                        raise ValueError
                except ValueError:
                    errors.append({"key": key, "code": "bad_size_param",
                                   "message": f"尺寸参数 {name}={value} 非法"})
    return {
        "ok": not errors,
        "checked": len(cache),
        "errors": errors,
        "warnings": warnings,
        "error_count": len(errors),
        "warning_count": len(warnings),
    }


def metrics_cdncache(cache: Any = 1) -> dict[str, Any]:
    """统计缓存规模、身份数、等价合并收益、签名与过期分布。"""
    if _is_seed(cache) or cache is None:
        cache = build_cdncache(load_cdncache(cache or 1))
    identities: dict[str, set[str]] = {}
    raw_urls: set[str] = set()
    signed = expired = 0
    versions: dict[str, int] = {}
    current = EPOCH_NOW
    for entry in cache.values():
        identities.setdefault(entry["identity"], set()).add(entry["key"])
        raw_urls.add(entry["url"])
        signed += 1 if entry.get("signed") else 0
        if entry.get("expires_at") is not None and entry["expires_at"] <= current:
            expired += 1
        if entry.get("version") is not None:
            versions[entry["identity"]] = max(versions.get(entry["identity"], 0), entry["version"])
    param_variants = sum(len(keys) - 1 for keys in identities.values() if len(keys) > 1)
    return {
        "entries": len(cache),
        "raw_urls": len(raw_urls),
        "unique_identities": len(identities),
        "param_variants": param_variants,
        "signed_entries": signed,
        "expired_entries": expired,
        "versioned_identities": len(versions),
        "latest_versions": dict(sorted(versions.items())),
        "keys": sorted(cache.keys()),
    }


def audit_cdncache(cache: Any = 1, requests: list[dict[str, Any]] | None = None, *,
                   now: float | None = None) -> dict[str, Any]:
    """审计六类问题并给出对应修法建议。"""
    if _is_seed(cache) or cache is None:
        seed = cache if _is_seed(cache) else 1
        cache = build_cdncache(load_cdncache(seed))
        requests = _demo_request_log(seed)
    current = _now(now)
    findings: list[dict[str, Any]] = []

    # 1) 弱缓存键：旧客户端只按图片身份存键，不同裁剪参数互相覆盖
    for key, entry in sorted(cache.items()):
        if entry.get("legacy_key"):
            findings.append({
                "code": "weak_cache_key", "severity": "high",
                "identity": entry["identity"],
                "detail": "缓存键只含图片标识，裁剪参数不同的小图/大图互相覆盖",
                "fix": "cdc_key_canonical：缓存键按规范化后的完整参数生成",
            })

    # 2) 版本陈旧：同身份存在更新版本，旧条目仍被命中
    latest: dict[str, int] = {}
    for entry in cache.values():
        if entry.get("version") is not None:
            latest[entry["identity"]] = max(latest.get(entry["identity"], 0), entry["version"])
    for key, entry in sorted(cache.items()):
        if entry.get("version") is not None and entry["version"] < latest.get(entry["identity"], 0):
            findings.append({
                "code": "stale_version", "severity": "high",
                "identity": entry["identity"],
                "detail": f"条目版本 v{entry['version']} 落后于最新 v{latest[entry['identity']]}",
                "fix": "cdc_version_param：升级携带版本参数绕开旧缓存",
            })

    # 3) 签名过期
    for key, entry in sorted(cache.items()):
        if entry.get("expires_at") is not None and entry["expires_at"] <= current:
            findings.append({
                "code": "expired_signed_url", "severity": "high",
                "identity": entry["identity"],
                "detail": f"签名地址已于 {entry['expires_at']} 过期",
                "fix": "cdc_expire_refresh：过期后刷新地址，避免破图",
            })

    # 4) EXIF 未校正
    for key, entry in sorted(cache.items()):
        orientation = entry.get("orientation")
        if orientation and orientation != 1 and not entry.get("exif_corrected"):
            findings.append({
                "code": "exif_not_corrected", "severity": "medium",
                "identity": entry["identity"],
                "detail": f"EXIF orientation={orientation} 未校正，图片方向横躺",
                "fix": "cdc_exif_orient：按元信息旋转/镜像后再输出",
            })

    # 5) 等价请求未合并
    if requests:
        seen: dict[str, int] = {}
        for event in requests:
            if event.get("op") != "request":
                continue
            key = cdc_key_canonical(event["url"])["key"]
            seen[key] = seen.get(key, 0) + 1
        for key, count in sorted(seen.items()):
            if count > 1:
                findings.append({
                    "code": "unmerged_equivalents", "severity": "medium",
                    "identity": key.split("?", 1)[0],
                    "detail": f"同一规范化键 {key} 发起了 {count} 次独立请求",
                    "fix": "cdc_equivalence_merge：等价请求合并，只发一次真实下载",
                })

    # 6) 版本升级后旧键未清理（需要前缀清理）
    for identity, versions in latest.items():
        stale_keys = [
            key for key, entry in cache.items()
            if entry["identity"] == identity
            and entry.get("version") is not None
            and entry["version"] < versions
        ]
        if stale_keys:
            findings.append({
                "code": "purge_gap", "severity": "medium", "identity": identity,
                "detail": f"升级后仍残留 {len(stale_keys)} 个旧版本键: {sorted(stale_keys)}",
                "fix": "cdc_prefix_purge：按图片身份前缀一次性清理所有旧副本",
            })

    return {
        "findings": findings,
        "finding_count": len(findings),
        "by_severity": {
            level: sum(1 for f in findings if f["severity"] == level)
            for level in ("high", "medium", "low")
        },
        "checks": [
            "weak_cache_key", "stale_version", "expired_signed_url",
            "exif_not_corrected", "unmerged_equivalents", "purge_gap",
        ],
    }


def fallback_cdncache(url: Any = 1, *, loader: Callable[[str], Any] | None = None,
                      fallbacks: list[str] | None = None,
                      now: float | None = None) -> dict[str, Any]:
    """加载兜底链：原地址 -> 过期刷新重试 -> 备用地址 -> 内联占位图。"""
    if _is_seed(url) or url is None:
        seed = url if _is_seed(url) else 1
        demo = _demo_urls(seed)
        url = demo["expired"]
        loader = loader or _demo_loader(seed)
        fallbacks = fallbacks if fallbacks is not None else [demo["fallback"]]
    else:
        _reject_int(url, "fallback_cdncache")
    attempts: list[dict[str, Any]] = []

    def attempt(target: str, refreshed: bool = False) -> dict[str, Any] | None:
        try:
            data = loader(target)
            attempts.append({"url": target, "refreshed": refreshed, "ok": True})
            return {"ok": True, "url_used": target, "refreshed": refreshed,
                    "data": data, "attempts": attempts, "placeholder": False}
        except SignedUrlExpired:
            attempts.append({"url": target, "refreshed": refreshed, "ok": False,
                             "reason": "expired"})
            if not refreshed:
                fresh = cdc_expire_refresh(target, now=now, force=True)
                return attempt(fresh["signed_url"], refreshed=True)
            return None
        except Exception as exc:  # 其它错误降级到下一候选
            attempts.append({"url": target, "refreshed": refreshed, "ok": False,
                             "reason": type(exc).__name__})
            return None

    result = attempt(url)
    if result is None:
        for candidate in fallbacks or []:
            result = attempt(candidate)
            if result is not None:
                break
    if result is None:
        attempts.append({"url": PLACEHOLDER_SVG[:48] + "...", "ok": True, "reason": "placeholder"})
        result = {"ok": False, "url_used": None, "refreshed": False,
                  "data": PLACEHOLDER_SVG, "attempts": attempts, "placeholder": True}
    return result


def determinism_cdncache(urls: Any = 1, *, iterations: int = 5) -> dict[str, Any]:
    """验证规范化键的确定性：重复调用、乱序输入都必须得到同一组键。"""
    if _is_seed(urls) or urls is None:
        seed = urls or 1
        urls = _demo_urls(seed)["equivalent"] + [e["url"] for e in _demo_dataset(seed)]
    baseline = [cdc_key_canonical(u)["key"] for u in urls]
    evidence = [{"url": u, "key": k} for u, k in zip(urls, baseline)]
    rng = random.Random(42)
    orderings_checked = 1
    stable = True
    for _ in range(iterations - 1):
        shuffled = list(urls)
        rng.shuffle(shuffled)
        shuffled_keys = {u: cdc_key_canonical(u)["key"] for u in shuffled}
        orderings_checked += 1
        if [shuffled_keys[u] for u in urls] != baseline:
            stable = False
            break
        # 同一输入重复计算也必须逐字节一致
        if any(cdc_key_canonical(u)["key"] != shuffled_keys[u] for u in urls):
            stable = False
            break
    return {
        "ok": stable,
        "iterations": iterations,
        "orderings_checked": orderings_checked,
        "url_count": len(urls),
        "unique_keys": len(set(baseline)),
        "evidence": evidence,
    }


def _apply_replay_events(events: list[dict[str, Any]]) -> tuple[CdnCache, list[dict[str, Any]]]:
    """重放事件流，返回重建出的缓存与执行轨迹。"""
    cache = CdnCache()
    trace: list[dict[str, Any]] = []
    for seq, event in enumerate(events):
        op = event["op"]
        if op == "request":
            cache.register(_entry_from_url(event["url"]))
        elif op == "refresh":
            refreshed = cdc_expire_refresh(event["url"], now=event.get("now"), force=True)
            cache.register(_entry_from_url(refreshed["signed_url"]))
        elif op == "bump_version":
            bumped = cdc_version_param(event["url"], event.get("version"))
            cache.register(_entry_from_url(bumped["new_url"]))
        elif op == "purge":
            report = cdc_prefix_purge(cache, event["prefix"])
            trace.append({"seq": seq, "op": op, "purged_count": report["purged_count"]})
            continue
        else:
            raise ValueError(f"未知事件类型: {op}")
        trace.append({"seq": seq, "op": op, "size": len(cache)})
    return cache, trace


def replay_cdncache(events: Any = 1) -> dict[str, Any]:
    """事件溯源：重放请求/刷新/升级/清理事件，重建缓存状态。"""
    if _is_seed(events) or events is None:
        events = _demo_events(events or 1)
    cache, trace = _apply_replay_events(events)

    # 再重放一次，最终状态必须完全一致（确定性回放）
    second, _ = _apply_replay_events(events)
    replay_ok = sorted(second.keys()) == sorted(cache.keys())
    return {
        "ok": replay_ok,
        "events_applied": len(events),
        "state": dict(cache),
        "size": len(cache),
        "trace": trace,
    }


# ---------------------------------------------------------------------------
# 内置确定性演示数据
# ---------------------------------------------------------------------------

def _demo_urls(seed: int = 1) -> dict[str, Any]:
    base = f"https://img{seed}.example.com/catalog/shoe.jpg"
    small = f"{base}?w=120&h=120&q=80"
    # 参数顺序不同 + 大小写/别名差异，规范化后应与 small 同键
    reordered = f"{base}?q=80&height=120&WIDTH=120"
    # 带签名的同一资源（易失参数不进键）
    signed = f"{base}?w=120&h=120&q=80&expires={EPOCH_NOW + DEFAULT_TTL}&sign=abc123"
    large = f"{base}?w=800&h=800&q=90"
    versioned = f"{base}?w=120&h=120&v=2"
    expired = f"{base}?w=120&h=120&expires={EPOCH_NOW - 10}&sign=deadbeef"
    identity = f"img{seed}.example.com/catalog/shoe.jpg"
    other = f"https://img{seed}.example.com/catalog/hat.jpg?w=200&h=200"
    return {
        "base": base,
        "identity": identity,
        "variants": [small, large],
        "equivalent": [small, reordered, signed, small, reordered],
        "signed": signed,
        "versioned": versioned,
        "expired": expired,
        "fallback": other,
    }


def _demo_dataset(seed: int = 1) -> list[dict[str, Any]]:
    d = _demo_urls(seed)
    raw = [
        d["variants"][0],                 # 小图
        d["equivalent"][1],               # 同键异序
        d["signed"],                      # 签名副本，同键
        d["variants"][1],                 # 大图，不同键
        d["versioned"],                   # v2
        f"{d['base']}?w=120&h=120&v=1",  # 旧版本 v1（审计用）
        d["expired"],                     # 过期签名（审计用）
        d["fallback"],                    # 另一身份
    ]
    entries = [_entry_from_url(url) for url in raw]
    # 旧客户端遗留：只用图片身份做键，小图被大图覆盖（问题 1 的现场）
    legacy = _entry_from_url(f"{d['base']}?w=60&h=60")
    legacy["key"] = legacy["identity"]
    legacy["legacy_key"] = True
    entries.append(legacy)
    # 原图携带 EXIF orientation=6 但未校正，放大查看时横躺（问题 4 的现场）
    exif = _entry_from_url(f"{d['base']}?w=1600&h=1600")
    exif["orientation"] = 6
    exif["exif_corrected"] = False
    entries.append(exif)
    return entries


def _demo_request_log(seed: int = 1) -> list[dict[str, Any]]:
    d = _demo_urls(seed)
    return [
        {"op": "request", "url": d["equivalent"][0]},
        {"op": "request", "url": d["equivalent"][1]},
        {"op": "request", "url": d["equivalent"][2]},
        {"op": "request", "url": d["fallback"]},
    ]


def _demo_events(seed: int = 1) -> list[dict[str, Any]]:
    d = _demo_urls(seed)
    return [
        {"op": "request", "url": d["equivalent"][0]},
        {"op": "request", "url": d["equivalent"][1]},  # 同键，幂等
        {"op": "bump_version", "url": d["versioned"], "version": 3},
        {"op": "refresh", "url": d["expired"], "now": EPOCH_NOW},
        {"op": "purge", "prefix": d["identity"]},
    ]


def _demo_loader(seed: int = 1) -> Callable[[str], Any]:
    refreshed: set[str] = set()
    d = _demo_urls(seed)

    def loader(url: str) -> bytes:
        if is_signed_url_expired(url, now=EPOCH_NOW) and url not in refreshed:
            refreshed.add(url)
            raise SignedUrlExpired(url)
        if d["fallback"] in url:
            return b"fallback-image-bytes"
        if url.startswith("data:"):
            return url.encode()
        return b"image-bytes"

    return loader
