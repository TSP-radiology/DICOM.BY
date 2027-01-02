#!/usr/bin/env python3
"""Независимый открытый верификатор DICOM.BY (версия 1.9.0, международный SHA-256 + СТБ 34.101.31 БЕЛАРУСЬ, MIT).

Зависимости: стандартная библиотека Python 3.9+ (опционально пакет `cryptography` для проверки подписей Ed25519).
Не требует установленного pydicom, DCMTK, bee2.dll или закрытых бинарников DICOM.BY.

Проверяет:
  1. Сертификаты выпуска (.deid.json) и записи об отказе (.refused.json):
     - печать учреждения HMAC-SHA-256 или СТБ 34.101.31/47 belt-hmac (--belarus-stb / автоопределение);
     - побайтовый SHA-256 или СТБ 34.101.31 belt-hash выходного DICOM-файла и контрактные инварианты исходов PROVEN/SCREENED/REVIEW/REFUSED;
     - бинарную структуру DICOM Part 10 (нулевая 128-байтовая преамбула + DICM, совпадение SOPInstanceUID в
       File Meta (0002,0003) и наборе данных (0008,0018), PatientIdentityRemoved (0012,0062) = YES,
       отсутствие неразрешённых приватных тегов, контроль SHA-256 / belt-hash инкапсулированных сжатых фрагментов при
       Zero-Recompression Bitstream Pass-Through и строгое выполнение DICOM PS3.15 E.3.6:
       при коде 113107 обязателен LongitudinalTemporalInformationModified (0028,0303) = MODIFIED на верхнем
       уровне и во всех вложенных последовательностях SQ);
     - при передаче --input <in.dcm>: независимую парную сверку удаления входных PHI (ФИО, ID, дата рождения,
       AccessionNumber), сдвига дат, перегенерации UID в корень 2.25.* и побайтового совпадения сжатых фрагментов;
  2. Акт необратимого обезличивания Контура Б по Закону РБ № 99-З (--act-99z АКТ_НЕОБРАТИМОГО_ОБЕЗЛИЧИВАНИЯ_99З.json);
  3. Журнал шлюза Gateway Pro (.jsonl) по непрерывной криптографической цепи (prev + entry_hmac + .head.json);
  4. Подпись Ed25519 манифеста обновлений (--manifest / --update-manifest);
  5. Подпись Ed25519 паспорта релиза (--evidence), оба SHA-256 таблицы admission_v9.json (--admission),
     SHA-256 всех политик PS3.15 (--policies-dir), нормативных документов (--docs-dir) и CycloneDX SBOM (--sbom).
     При комбинированном вызове выполняются ВСЕ переданные проверки с агрегацией кода возврата.
"""
import argparse
import base64
import hashlib
import hmac
import json
import math
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:  # pragma: no cover - Ed25519 требуется только для --manifest / --evidence
    InvalidSignature = Exception  # type: ignore[assignment,misc]
    Ed25519PublicKey = None  # type: ignore[assignment,misc]

# Таблица подстановок H СТБ 34.101.31-2020 (чистый Python stdlib для belt-hash и belt-hmac без внешних зависимостей)
_BELT_H = bytes.fromhex(
    "B194BAC80A08F53B366D008E584A5DE48504FA9D1BB6C7AC252E72C202FDCE0D"
    "5BE3D61217B96181FE6786AD716B890B5CB0C0FF33C356B835C405AED8E07F99"
    "E12BDC1AE28257EC703FCCF095EE8DF1C1AB76389FE678CAF7C6F860D5BB9C4F"
    "F33C657B637C306ADD4EA7799EB23D313E98B56E27D3BCCF591E181F4C5AB793"
    "E9DEE72C8F0C0FA62DDB49F46F73964706075316ED247A3739CBA38303A98BF6"
    "92BD9B1CE5D141015445FBC95E4D0EF2682080AA227D642F2687F93490405511"
    "BE32971343FC9A48A02A885F194B09A17ECDA4D01544AF8CA58450BF66D2E88A"
    "A2D7465242A8DFB36974C551EB232921D4EFD9B43A622875911410EA776CDA1D"
)


def _belt_g(u: int, r: int) -> int:
    y = (
        _BELT_H[u & 0xFF]
        | (_BELT_H[(u >> 8) & 0xFF] << 8)
        | (_BELT_H[(u >> 16) & 0xFF] << 16)
        | (_BELT_H[(u >> 24) & 0xFF] << 24)
    )
    return ((y << r) | (y >> (32 - r))) & 0xFFFFFFFF


def _belt_block_enc(block16: bytes, key32: bytes) -> bytes:
    a, b, c, d = struct.unpack("<4I", block16)
    k = struct.unpack("<8I", key32)
    for i in range(1, 9):
        b ^= _belt_g((a + k[(7 * i - 7) & 7]) & 0xFFFFFFFF, 5)
        c ^= _belt_g((d + k[(7 * i - 6) & 7]) & 0xFFFFFFFF, 21)
        a = (a - _belt_g((b + k[(7 * i - 5) & 7]) & 0xFFFFFFFF, 13)) & 0xFFFFFFFF
        e = _belt_g((b + c + k[(7 * i - 4) & 7]) & 0xFFFFFFFF, 21) ^ i
        b = (b + e) & 0xFFFFFFFF
        c = (c - e) & 0xFFFFFFFF
        d = (d + _belt_g((c + k[(7 * i - 3) & 7]) & 0xFFFFFFFF, 13)) & 0xFFFFFFFF
        b ^= _belt_g((a + k[(7 * i - 2) & 7]) & 0xFFFFFFFF, 21)
        c ^= _belt_g((d + k[(7 * i - 1) & 7]) & 0xFFFFFFFF, 5)
        a, b = b, a
        c, d = d, c
        b, c = c, b
    return struct.pack("<4I", b, d, a, c)


def _xor16(x: bytes, y: bytes) -> bytes:
    return bytes(ax ^ by for ax, by in zip(x, y))


def _belt_compr(h32: bytes, x32: bytes) -> Tuple[bytes, bytes]:
    h0, h1 = h32[:16], h32[16:32]
    x0, x1 = x32[:16], x32[16:32]
    h01 = _xor16(h0, h1)
    sd = _xor16(_belt_block_enc(h01, x32), h01)
    nh0 = _xor16(_belt_block_enc(x0, sd + h1), x0)
    nh1 = _xor16(_belt_block_enc(x1, bytes(b ^ 0xFF for b in sd) + h0), x1)
    return sd, nh0 + nh1


class BeltStreamHasher:
    """Потоковый хэшер СТБ 34.101.31-2020 belt-hash (256 бит)."""

    def __init__(self) -> None:
        self._h = _BELT_H[:32]
        self._s = b"\x00" * 16
        self._buf = bytearray()
        self._total = 0

    def update(self, chunk: bytes) -> None:
        if not chunk:
            return
        self._total += len(chunk)
        self._buf.extend(chunk)
        mv = memoryview(self._buf)
        pos = 0
        n = len(self._buf)
        while pos + 32 <= n:
            sd, self._h = _belt_compr(self._h, bytes(mv[pos : pos + 32]))
            self._s = _xor16(self._s, sd)
            pos += 32
        if pos > 0:
            del mv
            del self._buf[:pos]

    def digest(self) -> bytes:
        h = self._h
        s = self._s
        if self._buf:
            rem = bytes(self._buf) + b"\x00" * (32 - len(self._buf))
            sd, h = _belt_compr(h, rem)
            s = _xor16(s, sd)
        _, out = _belt_compr(h, (self._total * 8).to_bytes(16, "little") + s)
        return out

    def hexdigest(self) -> str:
        return self.digest().hex()


def belt_hash_stb_bytes(data: bytes) -> bytes:
    bh = BeltStreamHasher()
    bh.update(data)
    return bh.digest()


def belt_hash_stb_hex(data: bytes) -> str:
    return belt_hash_stb_bytes(data).hex()


def belt_hmac_stb_hex(key_bytes: bytes, msg: bytes) -> str:
    """СТБ 34.101.31 / СТБ 34.101.47 belt-hmac (блок 32 октета)."""
    k = belt_hash_stb_bytes(key_bytes) if len(key_bytes) > 32 else key_bytes
    k = k + b"\x00" * (32 - len(k))
    ipad = bytes(b ^ 0x36 for b in k)
    opad = bytes(b ^ 0x5C for b in k)
    inner = belt_hash_stb_bytes(ipad + msg)
    return belt_hash_stb_hex(opad + inner)

UPDATE_ED25519_PUB_HEX = "e3e4a53f46c919f587460c6522c00c9e53299f1c564619d997ccb6d21b8b45c7"
VALID_OUTCOMES = {"PROVEN", "SCREENED", "REVIEW", "REFUSED"}
RELEASABLE_OUTCOMES = {"PROVEN", "SCREENED"}
SCREENED_PIXEL_CHECKS = {
    "checked_not_found",
    "checked_found_masked",
    "checked_found_verified",
    "curator_approved",
}
LONG_LEN_VRS = {b"OB", b"OD", b"OF", b"OL", b"OV", b"OW", b"SQ", b"SV", b"UC", b"UN", b"UR", b"UT", b"UV"}
IMPLICIT_KNOWN_SQ_TAGS = {
    (0x0008, 0x1110),
    (0x0008, 0x1115),
    (0x0008, 0x1140),
    (0x0012, 0x0064),
    (0x0028, 0x3000),
    (0x0028, 0x3010),
    (0x0040, 0x0275),
    (0x0040, 0xA043),
    (0x0040, 0xA730),
    (0x5200, 0x9229),
    (0x5200, 0x9230),
}


def b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


class _RawJsonFloat(float):
    """Сохраняет исходный текстовый вид float из JSON (совместимость Grisu2/nlohmann::json <-> Python)."""

    def __new__(cls, raw_lexeme: str) -> "_RawJsonFloat":
        obj = super().__new__(cls, raw_lexeme)
        obj.raw_lexeme = raw_lexeme
        return obj


def _loads_preserve_floats(text: str) -> Any:
    return json.loads(text, parse_float=_RawJsonFloat)


def _canonical_json_value(val: Any) -> str:
    if isinstance(val, _RawJsonFloat):
        return val.raw_lexeme
    if isinstance(val, dict):
        items = ",".join(
            f"{json.dumps(str(k), ensure_ascii=False)}:{_canonical_json_value(v)}"
            for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))
        )
        return "{" + items + "}"
    if isinstance(val, list):
        return "[" + ",".join(_canonical_json_value(v) for v in val) + "]"
    return json.dumps(val, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def canonical_json_str(obj: Any) -> str:
    return _canonical_json_value(obj)


def canonical_json_bytes(obj: dict) -> bytes:
    return canonical_json_str(obj).encode("utf-8")


def sha256_file_hex(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def belt_hash_file_hex(path: Path) -> str:
    bh = BeltStreamHasher()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            bh.update(chunk)
    return bh.hexdigest().lower()


def mac_hex(key_bytes: bytes, msg: bytes, belarus_stb: bool = False) -> str:
    if belarus_stb:
        return belt_hmac_stb_hex(key_bytes, msg).lower()
    return hmac.new(key_bytes, msg, hashlib.sha256).hexdigest().lower()


def text_hmac_hex16(key_bytes: bytes, domain: str, value: str, belarus_stb: bool = False) -> str:
    msg = f"dicom-anonymizer|{domain}|{value}".encode("utf-8")
    return mac_hex(key_bytes, msg, belarus_stb=belarus_stb)[:16]


def is_hex64(s: str) -> bool:
    return len(s) == 64 and all(c in "0123456789abcdef" for c in s.lower())


def load_key_file_bytes(key_path: Path) -> bytes:
    raw = key_path.read_bytes()
    if raw.startswith(b"DCMDPAP1") or raw.startswith(b"DCMBKWP1"):
        fmt = "DCMBKWP1 (СТБ 34.101.31 belt-kwp + Windows DPAPI)" if raw.startswith(b"DCMBKWP1") else "Windows DPAPI (DCMDPAP1)"
        raise ValueError(
            f"Файл ключа {key_path.name} защищён контейнером {fmt}. "
            "Используйте нативный dicom-verify.exe --key-dpapi на рабочей станции Windows "
            "или передайте hex-ключ через --key-hex / текстовый .key."
        )
    if not raw:
        raise ValueError(f"Файл ключа пуст: {key_path}")
    try:
        text = raw.decode("utf-8-sig", errors="strict")
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            cleaned = "".join(ch for ch in stripped if ch not in " \t\r\n")
            if cleaned.lower().startswith("0x"):
                cleaned = cleaned[2:]
            if len(cleaned) >= 32 and len(cleaned) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in cleaned):
                return bytes.fromhex(cleaned)
    except UnicodeDecodeError:
        pass
    # Поддержка сырого бинарного ключа (16, 24 или 32 байта), если файл не является ASCII-hex строкой
    if len(raw) in (16, 24, 32):
        return raw
    raise ValueError(
        f"Некорректный формат ключа в {key_path.name}: ожидается 64-символьная hex-строка (>=32 hex) "
        f"или сырой бинарный ключ 16/24/32 байта (получено {len(raw)} байт)."
    )


class DicomInspection:
    def __init__(self) -> None:
        self.meta_tags: Dict[Tuple[int, int], bytes] = {}
        self.top_tags: Dict[Tuple[int, int], bytes] = {}
        self.all_values: List[Tuple[str, Tuple[int, int], bytes]] = []
        self.deid_codes: Set[str] = set()
        self.private_tags: List[str] = []
        self.nested_ltim: List[Tuple[str, str]] = []
        self.has_pixel_data: bool = False
        self.encapsulated_pixel_sha256: str = ""
        self.encapsulated_pixel_belt_hash: str = ""
        self.header_end_offset: int = 0


def _decode_str(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace").strip(" \t\r\n\x00")


def _skip_undefined_value(buf: bytes, pos: int, end: int) -> int:
    """Пропускает неопределённую длину (0xFFFFFFFF) вплоть до Sequence Delimitation Item (FFFE,E0DD)."""
    depth = 1
    p = pos
    while p + 8 <= end and depth > 0:
        g, e, ln = struct.unpack_from("<HHI", buf, p)
        p += 8
        if g == 0xFFFE and e == 0xE0DD:
            depth -= 1
            continue
        if g == 0xFFFE and e == 0xE00D:
            continue
        if g == 0xFFFE and e == 0xE000:
            if ln != 0xFFFFFFFF:
                p = min(end, p + ln)
            continue
        if ln == 0xFFFFFFFF:
            depth += 1
        else:
            p = min(end, p + ln)
    return p


def _parse_dataset_region(
    buf: bytes,
    start: int,
    end: int,
    implicit_vr: bool,
    path_prefix: str,
    depth: int,
    in_dmcs: bool,
    out: DicomInspection,
) -> int:
    if depth > 32:
        raise ValueError("Превышена максимальная глубина вложенности SQ (> 32)")
    p = start
    while p + 8 <= end:
        g, e = struct.unpack_from("<HH", buf, p)
        if g == 0xFFFE:
            if e in (0xE00D, 0xE0DD):
                return p + 8
            if e == 0xE000:
                ln = struct.unpack_from("<I", buf, p + 4)[0]
                p += 8
                if ln != 0xFFFFFFFF:
                    p = min(end, p + ln)
                continue
        if depth == 0 and (g, e) in ((0x7FE0, 0x0008), (0x7FE0, 0x0009), (0x7FE0, 0x0010)):
            out.has_pixel_data = True
            if out.header_end_offset == 0:
                out.header_end_offset = p
            if (g, e) == (0x7FE0, 0x0010) and not implicit_vr and p + 12 <= end:
                px_ln = struct.unpack_from("<I", buf, p + 8)[0]
                if px_ln == 0xFFFFFFFF:
                    h_enc = hashlib.sha256()
                    bh_enc = BeltStreamHasher()
                    ip = p + 12
                    saw_delim = False
                    while ip + 8 <= end:
                        ig, ie, iln = struct.unpack_from("<HHI", buf, ip)
                        ip += 8
                        if ig == 0xFFFE and ie == 0xE0DD:
                            saw_delim = True
                            break
                        if ig == 0xFFFE and ie == 0xE000 and iln != 0xFFFFFFFF and ip + iln <= end:
                            if iln > 0:
                                frag = buf[ip : ip + iln]
                                h_enc.update(frag)
                                bh_enc.update(frag)
                            ip += iln
                        else:
                            break
                    if saw_delim:
                        out.encapsulated_pixel_sha256 = h_enc.hexdigest().lower()
                        out.encapsulated_pixel_belt_hash = bh_enc.hexdigest().lower()
                        p = ip
                        continue
            if not implicit_vr and p + 12 <= end:
                px_ln_chk = struct.unpack_from("<I", buf, p + 8)[0]
                if px_ln_chk == 0xFFFFFFFF:
                    return end
            # Нативный PixelData с конечной длиной: продвигаемся обычным разбором тега и продолжаем чтение хвоста!

        tag_label = f"({g:04X},{e:04X})"
        cur_path = f"{path_prefix}/{tag_label}" if path_prefix else tag_label

        if g > 0x0008 and (g % 2 == 1):
            out.private_tags.append(cur_path)

        if implicit_vr:
            ln = struct.unpack_from("<I", buf, p + 4)[0]
            hdr = 8
            peek_item = (
                ln != 0xFFFFFFFF
                and ln >= 8
                and p + 8 + 8 <= end
                and buf[p + 8 : p + 12] == b"\xfe\xff\x00\xe0"
                and (
                    struct.unpack_from("<I", buf, p + 12)[0] == 0xFFFFFFFF
                    or 8 + struct.unpack_from("<I", buf, p + 12)[0] <= ln
                )
            )
            is_sq = ((ln == 0xFFFFFFFF) or ((g, e) in IMPLICIT_KNOWN_SQ_TAGS) or peek_item) and (g, e) not in ((0x7FE0, 0x0008), (0x7FE0, 0x0009), (0x7FE0, 0x0010))
        else:
            vr = buf[p + 4 : p + 6]
            if vr in LONG_LEN_VRS:
                if p + 12 > end:
                    break
                ln = struct.unpack_from("<I", buf, p + 8)[0]
                hdr = 12
            else:
                ln = struct.unpack_from("<H", buf, p + 6)[0]
                hdr = 8
            is_sq = vr == b"SQ"

        val_start = p + hdr
        if is_sq:
            is_this_dmcs = in_dmcs or (depth == 0 and (g, e) == (0x0012, 0x0064))
            if ln == 0xFFFFFFFF:
                ip = val_start
                idx = 0
                while ip + 8 <= end:
                    ig, ie, iln = struct.unpack_from("<HHI", buf, ip)
                    ip += 8
                    if ig == 0xFFFE and ie == 0xE0DD:
                        break
                    if ig == 0xFFFE and ie == 0xE000:
                        if iln == 0xFFFFFFFF:
                            ip = _parse_dataset_region(
                                buf, ip, end, implicit_vr, f"{cur_path}[{idx}]", depth + 1, is_this_dmcs, out
                            )
                        else:
                            item_end = min(end, ip + iln)
                            _parse_dataset_region(
                                buf, ip, item_end, implicit_vr, f"{cur_path}[{idx}]", depth + 1, is_this_dmcs, out
                            )
                            ip = item_end
                        idx += 1
                    else:
                        break
                p = ip
            else:
                sq_end = min(end, val_start + ln)
                ip = val_start
                idx = 0
                while ip + 8 <= sq_end:
                    ig, ie, iln = struct.unpack_from("<HHI", buf, ip)
                    ip += 8
                    if ig == 0xFFFE and ie == 0xE000:
                        if iln == 0xFFFFFFFF:
                            ip = _parse_dataset_region(
                                buf, ip, sq_end, implicit_vr, f"{cur_path}[{idx}]", depth + 1, is_this_dmcs, out
                            )
                        else:
                            item_end = min(sq_end, ip + iln)
                            _parse_dataset_region(
                                buf, ip, item_end, implicit_vr, f"{cur_path}[{idx}]", depth + 1, is_this_dmcs, out
                            )
                            ip = item_end
                        idx += 1
                    else:
                        break
                p = sq_end
            continue

        if ln == 0xFFFFFFFF:
            p = _skip_undefined_value(buf, val_start, end)
            continue

        val_end = min(end, val_start + ln)
        val_bytes = buf[val_start:val_end]
        if depth == 0:
            out.top_tags[(g, e)] = val_bytes
        else:
            if (g, e) == (0x0028, 0x0303):
                out.nested_ltim.append((cur_path, _decode_str(val_bytes).upper()))
            if in_dmcs and (g, e) == (0x0008, 0x0100):
                out.deid_codes.add(_decode_str(val_bytes))
        out.all_values.append((cur_path, (g, e), val_bytes))
        p = val_end

    if depth == 0 and out.header_end_offset == 0:
        out.header_end_offset = end
    return p


def inspect_dicom_part10(dcm_path: Path) -> DicomInspection:
    buf = dcm_path.read_bytes()
    if len(buf) < 132 or buf[128:132] != b"DICM":
        raise ValueError(f"{dcm_path.name}: отсутствует сигнатура DICM по смещению 128")
    if buf[:128] != b"\x00" * 128:
        raise ValueError(f"{dcm_path.name}: 128-байтовая преамбула не обнулена")

    info = DicomInspection()
    p = 132
    end = len(buf)
    while p + 8 <= end:
        g, e = struct.unpack_from("<HH", buf, p)
        if g != 0x0002:
            break
        vr = buf[p + 4 : p + 6]
        if vr in LONG_LEN_VRS:
            if p + 12 > end:
                raise ValueError(f"{dcm_path.name}: обрезан заголовок File Meta")
            ln = struct.unpack_from("<I", buf, p + 8)[0]
            hdr = 12
        else:
            ln = struct.unpack_from("<H", buf, p + 6)[0]
            hdr = 8
        val_end = min(end, p + hdr + ln)
        info.meta_tags[(g, e)] = buf[p + hdr : val_end]
        p = val_end

    ts_uid = _decode_str(info.meta_tags.get((0x0002, 0x0010), b""))
    if not ts_uid:
        raise ValueError(f"{dcm_path.name}: отсутствует (0002,0010) TransferSyntaxUID в File Meta")
    implicit_vr = ts_uid == "1.2.840.10008.1.2"
    _parse_dataset_region(buf, p, end, implicit_vr, "", 0, False, info)
    return info


def verify_dicom_binary_invariants(dcm_path: Path, outcome: str) -> Tuple[Optional[DicomInspection], int]:
    try:
        info = inspect_dicom_part10(dcm_path)
    except ValueError as exc:
        print(f"FAIL: нарушение структуры DICOM Part 10 ({exc})", file=sys.stderr)
        return None, 1

    meta_sop_inst = _decode_str(info.meta_tags.get((0x0002, 0x0003), b""))
    ds_sop_inst = _decode_str(info.top_tags.get((0x0008, 0x0018), b""))
    if not meta_sop_inst or meta_sop_inst != ds_sop_inst:
        print(
            f"FAIL: несовпадение SOPInstanceUID между File Meta ({meta_sop_inst!r}) и Dataset ({ds_sop_inst!r})",
            file=sys.stderr,
        )
        return None, 1

    pir = _decode_str(info.top_tags.get((0x0012, 0x0062), b"")).upper()
    want_pir = "YES" if outcome in RELEASABLE_OUTCOMES else "NO"
    if pir != want_pir:
        print(
            f"FAIL: PatientIdentityRemoved (0012,0062) = {pir!r}, ожидается {want_pir!r} для outcome={outcome}",
            file=sys.stderr,
        )
        return None, 1

    if outcome == "PROVEN" and info.has_pixel_data:
        print("FAIL: outcome=PROVEN недопустим для файла, содержащего PixelData / FloatPixelData (7FE0,0008..0010)", file=sys.stderr)
        return None, 1

    if "113100" not in info.deid_codes:
        print("FAIL: в (0012,0064) DeidentificationMethodCodeSequence отсутствует базовый код 113100", file=sys.stderr)
        return None, 1

    if "113111" not in info.deid_codes and info.private_tags:
        print(
            f"FAIL: обнаружены приватные теги без опции 113111 (Retain Safe Private): {info.private_tags[:5]}",
            file=sys.stderr,
        )
        return None, 1

    # DICOM PS3.15 E.1 / E.3.6 / E.3.7: проверка обязательного LongitudinalTemporalInformationModified (0028,0303)
    want_ltim = (
        "UNMODIFIED"
        if "113106" in info.deid_codes
        else ("MODIFIED" if "113107" in info.deid_codes else "REMOVED")
    )
    got_ltim = _decode_str(info.top_tags.get((0x0028, 0x0303), b"")).upper()
    if got_ltim != want_ltim:
        print(
            f"FAIL: несоответствие DICOM PS3.15 E.3.6 в {dcm_path.name}: "
            f"LongitudinalTemporalInformationModified (0028,0303) = {got_ltim!r}, ожидается {want_ltim!r}",
            file=sys.stderr,
        )
        return None, 1
    for npath, nval in info.nested_ltim:
        if nval != want_ltim:
            print(
                f"FAIL: вложенный {npath} = {nval!r} противоречит ожидаемому {want_ltim!r}",
                file=sys.stderr,
            )
            return None, 1

    return info, 0


def verify_pair_diff(in_path: Path, out_path: Path, out_info: DicomInspection) -> int:
    if not in_path.is_file():
        print(f"FAIL: входной DICOM-файл для парной сверки не найден: {in_path}", file=sys.stderr)
        return 1
    try:
        in_buf = in_path.read_bytes()
        in_info = inspect_dicom_part10(in_path)
    except ValueError as exc:
        print(f"FAIL: не удалось разобрать входной DICOM {in_path.name}: {exc}", file=sys.stderr)
        return 1

    out_raw_hdr = out_path.read_bytes()[: out_info.header_end_offset]
    sensitive_tags = [
        ((0x0010, 0x0010), "PatientName"),
        ((0x0010, 0x0020), "PatientID"),
        ((0x0010, 0x0030), "PatientBirthDate"),
        ((0x0008, 0x0050), "AccessionNumber"),
    ]
    for tag, tname in sensitive_tags:
        in_val = _decode_str(in_info.top_tags.get(tag, b""))
        if len(in_val) < 3:
            continue
        out_val = _decode_str(out_info.top_tags.get(tag, b""))
        if out_val == in_val:
            print(f"FAIL: парная сверка: атрибут {tname} не обезличен ({out_val!r})", file=sys.stderr)
            return 1
        # Проверяем отсутствие токенов ФИО/ID входа в сырых байтах заголовка выхода
        tokens = [tok for tok in in_val.replace("^", " ").split() if len(tok) >= 4]
        for tok in tokens:
            if tok.encode("utf-8") in out_raw_hdr:
                print(
                    f"FAIL: парная сверка: токен входного PHI {tok!r} ({tname}) обнаружен в заголовке {out_path.name}",
                    file=sys.stderr,
                )
                return 1

    if "113107" in out_info.deid_codes:
        in_sd = _decode_str(in_info.top_tags.get((0x0008, 0x0020), b""))
        out_sd = _decode_str(out_info.top_tags.get((0x0008, 0x0020), b""))
        if len(in_sd) == 8 and in_sd.isdigit():
            if not (len(out_sd) == 8 and out_sd.isdigit()):
                print(f"FAIL: парная сверка: некорректный формат сдвинутой StudyDate ({out_sd!r})", file=sys.stderr)
                return 1

    if "113110" not in out_info.deid_codes:
        for uid_tag, uname in [((0x0020, 0x000D), "StudyInstanceUID"), ((0x0020, 0x000E), "SeriesInstanceUID"), ((0x0008, 0x0018), "SOPInstanceUID")]:
            in_u = _decode_str(in_info.top_tags.get(uid_tag, b""))
            out_u = _decode_str(out_info.top_tags.get(uid_tag, b""))
            if in_u and (out_u == in_u or not out_u.startswith("2.25.")):
                print(f"FAIL: парная сверка: {uname} не перегенерирован в 2.25.* ({out_u!r})", file=sys.stderr)
                return 1

    _ = in_buf
    return 0


def verify_cert(
    cert_path: Path,
    key_bytes: Optional[bytes],
    allow_unsealed: bool = False,
    expect_refused: bool = False,
    admission_path: Optional[Path] = None,
    input_dcm_path: Optional[Path] = None,
    belarus_stb: bool = False,
) -> int:
    name_s = str(cert_path)
    is_refusal_file = name_s.endswith(".refused.json")
    is_deid_file = name_s.endswith(".deid.json")
    if not (is_refusal_file or is_deid_file):
        print(f"FAIL: ожидается файл *.deid.json или *.refused.json ({cert_path.name})", file=sys.stderr)
        return 1

    base_path = Path(name_s[: -len(".refused.json")] if is_refusal_file else name_s[: -len(".deid.json")])
    cert = _loads_preserve_floats(cert_path.read_text(encoding="utf-8"))
    outcome = cert.get("outcome")
    if outcome not in VALID_OUTCOMES:
        print(f"FAIL: недопустимый outcome={outcome!r} в {cert_path.name}", file=sys.stderr)
        return 1

    use_stb = belarus_stb
    if not use_stb:
        tool_blk = cert.get("tool") if isinstance(cert.get("tool"), dict) else {}
        csuite = str(tool_blk.get("crypto_suite") or "").upper()
        if "STB" in csuite or "34.101.31" in csuite:
            use_stb = True

    if key_bytes is None:
        if not allow_unsealed:
            print("FAIL: печать учреждения (seal) не проверена — не задан --key-hex или --key-file", file=sys.stderr)
            return 1
    else:
        if len(key_bytes) < 16:
            print(f"FAIL: длина ключа меньше 16 байт ({len(key_bytes)})", file=sys.stderr)
            return 1
        expected_seal = (cert.get("seal") or "").lower()
        body = {k: v for k, v in cert.items() if k not in ("seal", "created")}
        canon_b = canonical_json_bytes(body)
        computed = mac_hex(key_bytes, canon_b, belarus_stb=use_stb)
        if not belarus_stb and not use_stb and expected_seal and not hmac.compare_digest(expected_seal, computed):
            cand_stb = mac_hex(key_bytes, canon_b, belarus_stb=True)
            if hmac.compare_digest(expected_seal, cand_stb):
                use_stb = True
                computed = cand_stb
        if not expected_seal or not hmac.compare_digest(expected_seal, computed):
            alg_lbl = "belt-hmac СТБ 34.101.31/47" if use_stb else "HMAC-SHA-256"
            print(f"FAIL: подпись {alg_lbl} (seal) в {cert_path.name} не верна", file=sys.stderr)
            return 1

    # Записи об отказе (REFUSED)
    if is_refusal_file or outcome == "REFUSED":
        if not (is_refusal_file and outcome == "REFUSED"):
            print(f"FAIL: несоответствие суффикса сертификата и outcome={outcome!r}", file=sys.stderr)
            return 1
        if cert.get("output") is not None:
            print("FAIL: запись об отказе (.refused.json) содержит ненулевой блок output", file=sys.stderr)
            return 1
        q_file = base_path.parent / "_quarantine" / base_path.name
        if base_path.exists() or q_file.exists():
            print("FAIL: при outcome=REFUSED выходной или карантинный DICOM-файл существует на диске", file=sys.stderr)
            return 1
        if expect_refused:
            print(f"OK refusal_cert={cert_path.name} outcome=REFUSED seal_checked={key_bytes is not None}")
            return 0
        print(f"FAIL: сертификат фиксирует отказ обработки (outcome=REFUSED) в {cert_path.name}", file=sys.stderr)
        return 1

    if expect_refused:
        print(f"FAIL: ожидался сертификат отказа (REFUSED), но получен outcome={outcome!r}", file=sys.stderr)
        return 1

    if outcome not in RELEASABLE_OUTCOMES:
        print(f"FAIL: объект не выпущен наружу (outcome={outcome!r} требует проверки человеком)", file=sys.stderr)
        return 1

    if base_path.parent.name == "_quarantine":
        print(f"FAIL: выпущенный объект {base_path.name} находится внутри каталога _quarantine", file=sys.stderr)
        return 1

    out_info = cert.get("output")
    if not isinstance(out_info, dict):
        print(f"FAIL: отсутствует объект output в {cert_path.name}", file=sys.stderr)
        return 1
    out_sha = (out_info.get("sha256") or "").lower()
    cand_name = out_info.get("name") or ""
    if not is_hex64(out_sha):
        print(f"FAIL: отсутствует корректный output.sha256 в {cert_path.name}", file=sys.stderr)
        return 1
    if cand_name and cand_name != base_path.name:
        print(f"FAIL: output.name={cand_name!r} не совпадает с ожидаемым файлом {base_path.name!r}", file=sys.stderr)
        return 1
    if not base_path.is_file():
        print(f"FAIL: выходной DICOM-файл не найден рядом с сертификатом: {base_path.name}", file=sys.stderr)
        return 1

    actual = belt_hash_file_hex(base_path) if use_stb else sha256_file_hex(base_path)
    if not belarus_stb and not use_stb and not hmac.compare_digest(actual, out_sha):
        cand_belt = belt_hash_file_hex(base_path)
        if hmac.compare_digest(cand_belt, out_sha):
            use_stb = True
            actual = cand_belt
    if not hmac.compare_digest(actual, out_sha):
        alg_lbl = "belt-hash СТБ 34.101.31" if use_stb else "SHA-256"
        print(
            f"FAIL: {alg_lbl} выходного файла {base_path.name} не сходится (actual={actual}, cert={out_sha})",
            file=sys.stderr,
        )
        return 1

    pub = cert.get("publication")
    if pub != "released":
        print(
            f"FAIL: недопустимый статус publication={pub!r} для выпущенного объекта (ожидается 'released')",
            file=sys.stderr,
        )
        return 1

    adm = cert.get("admission")
    if not isinstance(adm, dict) or adm.get("admitted") is not True:
        print("FAIL: блок admission отсутствует или admission.admitted != true у выпущенного объекта", file=sys.stderr)
        return 1

    if admission_path is not None:
        if not admission_path.is_file():
            print(f"FAIL: файл политики допуска не найден: {admission_path}", file=sys.stderr)
            return 1
        adm_obj = json.loads(admission_path.read_text(encoding="utf-8"))
        want_rules_sha = str(adm_obj.get("sha256") or "").lower()
        cert_rules_sha = str((adm.get("allowlist") or {}).get("sha256") or "").lower()
        if want_rules_sha and (not cert_rules_sha or not hmac.compare_digest(want_rules_sha, cert_rules_sha)):
            print(
                f"FAIL: хэш правил admission в сертификате ({cert_rules_sha or 'отсутствует'}) "
                f"не совпадает с {admission_path.name} ({want_rules_sha})",
                file=sys.stderr,
            )
            return 1

    checks_blk = cert.get("checks") if isinstance(cert.get("checks"), dict) else {}
    ct_blk = (
        checks_blk.get("clinical_text")
        if isinstance(checks_blk.get("clinical_text"), dict)
        else (cert.get("clinical_text") if isinstance(cert.get("clinical_text"), dict) else {})
    )
    if str(ct_blk.get("text_outcome") or "").upper() == "REVIEW":
        print("FAIL: clinical_text.text_outcome == REVIEW недопустим для выпущенного объекта (PROVEN/SCREENED)", file=sys.stderr)
        return 1

    pc = cert.get("pixel_check")
    if outcome == "PROVEN":
        if pc != "no_pixels":
            print(f"FAIL: outcome=PROVEN допустим только при pixel_check='no_pixels' (получено {pc!r})", file=sys.stderr)
            return 1
    else:
        reasons_list = cert.get("outcome_reasons") if isinstance(cert.get("outcome_reasons"), list) else []
        sr_text_screened = pc == "no_pixels" and (ct_blk.get("text_lossy") is True or "TEXT_REDACTED_LOSSY" in reasons_list)
        if pc not in SCREENED_PIXEL_CHECKS and not sr_text_screened:
            print(f"FAIL: недопустимый pixel_check={pc!r} для outcome=SCREENED", file=sys.stderr)
            return 1

    px = cert.get("pixels") if isinstance(cert.get("pixels"), dict) else {}
    if pc == "checked_found_verified":
        kept_ann = px.get("kept_annotations")
        if px.get("vision_verified_kept") is not True or not isinstance(kept_ann, list) or len(kept_ann) == 0:
            print("FAIL: pixel_check=checked_found_verified без vision_verified_kept и kept_annotations", file=sys.stderr)
            return 1

    if pc == "curator_approved":
        cr = cert.get("curator_review")
        qo = cert.get("quarantine_origin")
        if not isinstance(cr, dict) or not isinstance(qo, dict):
            print("FAIL: pixel_check=curator_approved без блоков curator_review и quarantine_origin", file=sys.stderr)
            return 1
        cur_id = (cr.get("curator_id") or "").strip()
        cur_hmac = (cr.get("curator_hmac") or "").strip().lower()
        reason = (cr.get("reason") or "").strip()
        app_at = (cr.get("approved_at") or "").strip()
        prev_q = (cr.get("prev_quarantine_seal") or "").strip().lower()
        cert_prev = (cert.get("prev") or "").strip().lower()
        if not (cur_id and cur_hmac and reason and app_at and is_hex64(prev_q) and prev_q == cert_prev and qo.get("outcome") == "REVIEW"):
            print("FAIL: нарушена структура или связность цепи curator_review / quarantine_origin", file=sys.stderr)
            return 1
        if key_bytes is not None:
            want_chmac = text_hmac_hex16(key_bytes, "curator", cur_id, belarus_stb=use_stb)
            if not hmac.compare_digest(cur_hmac, want_chmac):
                print("FAIL: curator_hmac не подтверждён ключом учреждения", file=sys.stderr)
                return 1

    if px.get("review_required") is True or int(px.get("ignored_words") or 0) != 0:
        print("FAIL: блок pixels требует карантина (review_required / ignored_words)", file=sys.stderr)
        return 1
    if px.get("phi_in_pixels") is True and int(px.get("lines_masked") or 0) == 0:
        print("FAIL: phi_in_pixels=true при lines_masked=0", file=sys.stderr)
        return 1
    for ml in px.get("masked_lines") or []:
        if isinstance(ml, dict) and "text" in ml:
            print("FAIL: сертификат выданного объекта содержит поле text в pixels.masked_lines", file=sys.stderr)
            return 1

    # Бинарная инспекция выходного DICOM Part 10 (включая PS3.15 E.3.6 (0028,0303) = MODIFIED)
    dcm_info, rc_bin = verify_dicom_binary_invariants(base_path, outcome)
    if rc_bin != 0 or dcm_info is None:
        return 1

    # 0.9.4 Zero-Recompression Bitstream Pass-Through инвариант
    if px.get("bitstream_passthrough") is True:
        if int(px.get("lines_masked") or 0) != 0:
            print("FAIL: bitstream_passthrough=true недопустим при lines_masked > 0", file=sys.stderr)
            return 1
        cert_enc_sha = str(px.get("encapsulated_sha256") or "").lower()
        got_enc_sha = dcm_info.encapsulated_pixel_belt_hash if use_stb else dcm_info.encapsulated_pixel_sha256
        if not is_hex64(cert_enc_sha) or not got_enc_sha or not hmac.compare_digest(cert_enc_sha, got_enc_sha):
            print(
                f"FAIL: encapsulated_sha256 в сертификате ({cert_enc_sha}) не совпадает со сжатыми фрагментами файла ({got_enc_sha})",
                file=sys.stderr,
            )
            return 1

    pair_checked = False
    if input_dcm_path is not None:
        if verify_pair_diff(input_dcm_path, base_path, dcm_info) != 0:
            return 1
        if px.get("bitstream_passthrough") is True:
            in_info = inspect_dicom_part10(input_dcm_path)
            if not in_info.encapsulated_pixel_sha256 or not hmac.compare_digest(in_info.encapsulated_pixel_sha256, dcm_info.encapsulated_pixel_sha256):
                print("FAIL: парная сверка Zero-Recompression: сжатые фрагменты входа и выхода не совпадают побайтово", file=sys.stderr)
                return 1
        pair_checked = True

    ltim_s = _decode_str(dcm_info.top_tags.get((0x0028, 0x0303), b"")).upper()
    suite_s = "stb-34.101.31" if use_stb else "sha256"
    extra = f" pair_checked={pair_checked}" if pair_checked else ""
    print(
        f"OK cert={cert_path.name} outcome={outcome} pixel_check={pc} "
        f"ltim_0028_0303={ltim_s} crypto={suite_s} seal_checked={key_bytes is not None}{extra}"
    )
    return 0


def audit_zero_chain_hex(raw_line_utf8: bytes, belarus_stb: bool = False) -> str:
    return mac_hex(b"\x00", raw_line_utf8, belarus_stb=belarus_stb)


def audit_entry_hmac_hex(key_bytes: bytes, body_without_mac: dict, belarus_stb: bool = False) -> str:
    msg = b"dicom-anonymizer|gateway-audit-v2|" + canonical_json_bytes(body_without_mac)
    return mac_hex(key_bytes, msg, belarus_stb=belarus_stb)


def audit_head_hmac_hex(key_bytes: bytes, entries: int, head_sha256: str, belarus_stb: bool = False) -> str:
    msg = f"dicom-anonymizer|gateway-audit-head-v2|{entries}|{head_sha256.lower()}".encode("utf-8")
    return mac_hex(key_bytes, msg, belarus_stb=belarus_stb)


def verify_audit(
    audit_path: Path,
    key_bytes: Optional[bytes] = None,
    allow_unsealed: bool = False,
    expect_head_sha256: str = "",
    head_file_path: Optional[Path] = None,
    belarus_stb: bool = False,
) -> int:
    prev = ""
    count = 0
    for lineno, raw in enumerate(audit_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.rstrip("\r")
        if not line:
            continue
        try:
            rec = _loads_preserve_floats(line)
        except json.JSONDecodeError as exc:
            print(f"FAIL: повреждённый JSON в строке {lineno}: {exc}", file=sys.stderr)
            return 1
        if not isinstance(rec, dict) or "prev" not in rec or not isinstance(rec["prev"], str):
            print(f"FAIL: отсутствует строковое поле prev в строке {lineno}", file=sys.stderr)
            return 1
        if canonical_json_str(rec) != line:
            print(f"FAIL: нарушена каноническая запись JSON в строке {lineno}", file=sys.stderr)
            return 1
        if not hmac.compare_digest(rec["prev"], prev):
            print(f"FAIL: разрыв цепи prev в строке {lineno}", file=sys.stderr)
            return 1
        if "seal" in rec and rec["seal"] is not None:
            seal_v = str(rec["seal"])
            if seal_v and not is_hex64(seal_v):
                print(f"FAIL: некорректный формат поля seal в строке {lineno}", file=sys.stderr)
                return 1
        if key_bytes is not None:
            got_emac = str(rec.get("entry_hmac") or "").lower()
            if not is_hex64(got_emac):
                print(f"FAIL: отсутствует корректный entry_hmac в строке {lineno}", file=sys.stderr)
                return 1
            body = {k: v for k, v in rec.items() if k != "entry_hmac"}
            want_emac = audit_entry_hmac_hex(key_bytes, body, belarus_stb=belarus_stb)
            if not hmac.compare_digest(got_emac, want_emac):
                print(f"FAIL: недействительный entry_hmac в строке {lineno} (запись изменена)", file=sys.stderr)
                return 1
        prev = audit_zero_chain_hex(line.encode("utf-8"), belarus_stb=belarus_stb)
        count += 1

    if count == 0:
        print(f"FAIL: журнал аудита пуст ({audit_path.name})", file=sys.stderr)
        return 1

    anchored = False
    exp_head = expect_head_sha256.strip().lower()
    if exp_head:
        if not is_hex64(exp_head) or not hmac.compare_digest(prev, exp_head):
            print(
                f"FAIL: head_sha256 последней записи ({prev}) не совпадает с закреплённой вершиной ({exp_head})",
                file=sys.stderr,
            )
            return 1
        anchored = True

    cand_head = head_file_path if head_file_path is not None else Path(str(audit_path) + ".head.json")
    if cand_head.is_file():
        try:
            hobj = json.loads(cand_head.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            print(f"FAIL: повреждён файл вершины журнала {cand_head.name}: {exc}", file=sys.stderr)
            return 1
        h_entries = int(hobj.get("entries", -1))
        h_sha = str(hobj.get("head_sha256") or "").lower()
        if h_entries != count:
            print(
                f"FAIL: число записей журнала ({count}) не совпадает с {cand_head.name} ({h_entries}) — журнал усечён или дописан",
                file=sys.stderr,
            )
            return 1
        if not is_hex64(h_sha) or not hmac.compare_digest(h_sha, prev):
            print(
                f"FAIL: head_sha256 последней записи ({prev}) не совпадает с {cand_head.name} ({h_sha}) — хвост журнала изменён",
                file=sys.stderr,
            )
            return 1
        if key_bytes is not None:
            got_hmac = str(hobj.get("head_hmac") or "").lower()
            want_hmac = audit_head_hmac_hex(key_bytes, count, prev, belarus_stb=belarus_stb)
            if not is_hex64(got_hmac) or not hmac.compare_digest(got_hmac, want_hmac):
                print(f"FAIL: недействительный head_hmac в {cand_head.name}", file=sys.stderr)
                return 1
        anchored = True

    if key_bytes is not None:
        anchored = True

    if not anchored and not allow_unsealed:
        print(
            "FAIL: хвост журнала аудита не закреплён (передайте --key-file / --key-hex, --audit-head, "
            "--evidence с sample_audit_head_sha256 или файл .head.json; для только структурной проверки укажите --allow-unsealed)",
            file=sys.stderr,
        )
        return 1

    print(
        f"OK audit={audit_path.name} entries={count} head_sha256={prev[:16]}... "
        f"hmac_checked={key_bytes is not None} head_anchored={anchored}"
    )
    return 0


def verify_manifest(manifest_path: Path, pub_hex: str) -> int:
    obj = _loads_preserve_floats(manifest_path.read_text(encoding="utf-8"))
    sig_s = obj.get("signature_ed25519") or ""
    if not sig_s:
        print("FAIL: отсутствует signature_ed25519 в манифесте обновлений", file=sys.stderr)
        return 1
    msg = "|".join([
        "dicom-by-update-v1",
        str(obj["version"]),
        str(obj["published_at"]),
        str(obj["installer_url"]),
        str(obj["installer_sha256"]).lower(),
        str(int(obj["installer_size"])),
    ]).encode("utf-8")
    if Ed25519PublicKey is None:
        print("FAIL: для проверки подписи Ed25519 требуется пакет python `cryptography`", file=sys.stderr)
        return 2
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
    try:
        pub.verify(b64url_decode(sig_s), msg)
    except InvalidSignature:
        print("FAIL: подпись Ed25519 манифеста обновлений недействительна", file=sys.stderr)
        return 1
    print(f"OK manifest={manifest_path.name} version={obj['version']}")
    return 0


def verify_evidence(
    evidence_path: Path,
    admission_path: Optional[Path],
    policies_dir: Optional[Path],
    sbom_path: Optional[Path],
    pub_hex: str,
    docs_dir: Optional[Path] = None,
) -> int:
    if not evidence_path.is_file():
        print(f"FAIL: файл паспорта релиза не найден: {evidence_path}", file=sys.stderr)
        return 1
    obj = _loads_preserve_floats(evidence_path.read_text(encoding="utf-8"))
    sig_s = obj.get("signature_ed25519") or ""
    if not sig_s:
        print("FAIL: отсутствует signature_ed25519 в RELEASE_MANIFEST.json", file=sys.stderr)
        return 1
    body = {k: v for k, v in obj.items() if k not in ("signing_key_id", "signature_ed25519")}
    embed_pub = (obj.get("update_signing_pubkey_ed25519") or "").strip().lower()
    if embed_pub and embed_pub != pub_hex.lower():
        print("FAIL: встроенный публичный ключ в RELEASE_MANIFEST.json не совпадает с доверенным", file=sys.stderr)
        return 1
    if Ed25519PublicKey is None:
        print("FAIL: для проверки подписи Ed25519 требуется пакет python `cryptography`", file=sys.stderr)
        return 2
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
    try:
        pub.verify(b64url_decode(sig_s), canonical_json_bytes(body))
    except InvalidSignature:
        print("FAIL: подпись Ed25519 паспорта доказательств недействительна", file=sys.stderr)
        return 1

    std_shas = obj.get("core", {}).get("standards_sha256", {})
    if admission_path is not None:
        exp_sha = (
            std_shas.get(admission_path.name)
            or std_shas.get("admission_v7.json")
            or std_shas.get("admission_v6.json")
            or std_shas.get("admission_v5.json")
            or ""
        ).lower()
        act_sha = sha256_file_hex(admission_path)
        if not exp_sha or not hmac.compare_digest(exp_sha, act_sha):
            print(
                f"FAIL: побайтовый SHA-256 файла {admission_path.name} не совпадает (expected={exp_sha}, actual={act_sha})",
                file=sys.stderr,
            )
            return 1
        adm_obj = json.loads(admission_path.read_text(encoding="utf-8"))
        if isinstance(adm_obj, dict) and "sha256" in adm_obj:
            adm_body = {k: v for k, v in adm_obj.items() if k != "sha256"}
            canon_rules_sha = hashlib.sha256(canonical_json_bytes(adm_body)).hexdigest().lower()
            declared_rules_sha = str(adm_obj.get("sha256") or "").lower()
            if not hmac.compare_digest(canon_rules_sha, declared_rules_sha):
                print(
                    f"FAIL: канонический SHA-256 правил внутри {admission_path.name} нарушен ({canon_rules_sha} != {declared_rules_sha})",
                    file=sys.stderr,
                )
                return 1
            man_rules_sha = (obj.get("core", {}).get("admission_canonical_rules_sha256") or "").lower()
            if man_rules_sha and admission_path.name == f"admission_v{obj.get('core', {}).get('admission_version', '7')}.json":
                if not hmac.compare_digest(man_rules_sha, canon_rules_sha):
                    print(
                        f"FAIL: admission_canonical_rules_sha256 в RELEASE_MANIFEST.json не совпадает с правилами ({man_rules_sha} != {canon_rules_sha})",
                        file=sys.stderr,
                    )
                    return 1

    if policies_dir is not None:
        for fname, exp_s in std_shas.items():
            fp = policies_dir / fname
            if not fp.is_file():
                print(f"FAIL: отсутствует файл политики {fp}", file=sys.stderr)
                return 1
            act_s = sha256_file_hex(fp)
            if not hmac.compare_digest(act_s, str(exp_s).lower()):
                print(f"FAIL: SHA-256 файла политики {fname} не совпадает ({act_s} != {exp_s})", file=sys.stderr)
                return 1

    if docs_dir is not None:
        sc = obj.get("supply_chain") or {}
        for doc_name, sc_key in [
            ("DICOM_CONFORMANCE_STATEMENT.md", "conformance_statement_sha256"),
            ("KEY_LIFECYCLE_AND_PROVENANCE.md", "key_lifecycle_doc_sha256"),
            ("GATES.md", "gates_doc_sha256"),
        ]:
            exp_d = str(sc.get(sc_key) or "").lower()
            if not exp_d:
                continue
            dp = docs_dir / doc_name
            if not dp.is_file():
                print(f"FAIL: отсутствует нормативный документ {dp}", file=sys.stderr)
                return 1
            act_d = sha256_file_hex(dp)
            if not hmac.compare_digest(act_d, exp_d):
                print(f"FAIL: SHA-256 нормативного документа {doc_name} не совпадает ({act_d} != {exp_d})", file=sys.stderr)
                return 1

    if sbom_path is not None:
        exp_sbom = str((obj.get("supply_chain") or {}).get("sbom_cyclonedx_sha256") or "").lower()
        act_sbom = sha256_file_hex(sbom_path)
        if not exp_sbom or not hmac.compare_digest(exp_sbom, act_sbom):
            print(f"FAIL: SHA-256 SBOM ({act_sbom}) не совпадает с RELEASE_MANIFEST.json ({exp_sbom})", file=sys.stderr)
            return 1

    ver = obj.get("editions", {}).get("desktop_community", {}).get("version", "?")
    print(f"OK evidence={evidence_path.name} schema={obj.get('schema_version')} desktop={ver}")
    return 0


FORBIDDEN_EVIDENCE_LINKAGE_KEYS = frozenset({
    "input_sha256",
    "orig_patient_id",
    "orig_patient_name",
    "orig_birth_date",
    "orig_study_uid",
    "orig_series_uid",
    "orig_sop_uid",
    "orig_accession",
    "source_crosswalk",
    "source_rel_path",
})
REQUIRED_MATRIX_KEYS = (
    "METADATA_CHECKED",
    "PIXEL_CHECKED",
    "STRUCTURED_CONTENT_CHECKED",
    "COHORT_RISK_ASSESSED",
    "IMAGE_REID_TESTED",
    "DIAGNOSTIC_INTEGRITY_TESTED",
    "HUMAN_REVIEWED",
    "RELEASE_APPROVED",
)
ALLOWED_MATRIX_VALUES = frozenset({
    "CHECKED_PASS",
    "CHECKED_FAIL",
    "CHECKED_QUARANTINE_HELD",
    "CHECKED_WITH_REFUSALS",
    "ASSESSED",
    "PASSED",
    "FAILED",
    "NOT_TESTED",
    "NOT_SUPPORTED",
    "NOT_APPLICABLE",
    "INCONCLUSIVE",
})


def _is_strict_int(x: object) -> bool:
    return type(x) is int


def _is_strict_num(x: object) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(float(x))


def verify_evidence_package(
    package_path: Path,
    pub_hex: Optional[str] = None,
    key_bytes: Optional[bytes] = None,
    allow_unsealed: bool = False,
) -> int:
    try:
        obj = _loads_preserve_floats(package_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: не удалось прочитать Evidence Package {package_path}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(obj, dict):
        print("FAIL: Evidence Package должен быть JSON-объектом", file=sys.stderr)
        return 1

    if obj.get("schema_version") != "1.5.0" or obj.get("package_tier") != "EXTERNAL_EXPORT":
        print(
            f"FAIL: ожидается EXTERNAL_EXPORT schema_version=1.5.0, получено "
            f"tier={obj.get('package_tier')!r} schema={obj.get('schema_version')!r}",
            file=sys.stderr,
        )
        return 1

    pre_id_body = {
        k: v
        for k, v in obj.items()
        if k not in ("package_id", "integrity_seal", "signature_ed25519", "signing_pubkey_ed25519_hex")
    }
    expected_pid = "EVD-" + hashlib.sha256(canonical_json_bytes(pre_id_body)).hexdigest().upper()[:16]
    if obj.get("package_id") != expected_pid:
        print(
            f"FAIL: package_id не совпадает с каноническим SHA-256 содержимого ({obj.get('package_id')!r} != {expected_pid!r})",
            file=sys.stderr,
        )
        return 1

    def _find_forbidden(node: object, p_str: str = "$") -> Optional[str]:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in FORBIDDEN_EVIDENCE_LINKAGE_KEYS:
                    return f"запрещённый ключ связывания {k!r} в {p_str}"
                hit = _find_forbidden(v, f"{p_str}.{k}")
                if hit:
                    return hit
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                hit = _find_forbidden(item, f"{p_str}[{idx}]")
                if hit:
                    return hit
        return None

    forb = _find_forbidden(obj)
    if forb:
        print(f"FAIL: утечка внутренних данных во внешний Evidence Package ({forb})", file=sys.stderr)
        return 1

    vm = obj.get("verification_matrix")
    if not isinstance(vm, dict) or "ANONYMIZED" in vm:
        print("FAIL: некорректная verification_matrix (или найден фиктивный флаг ANONYMIZED)", file=sys.stderr)
        return 1
    for rk in REQUIRED_MATRIX_KEYS:
        if vm.get(rk) not in ALLOWED_MATRIX_VALUES:
            print(f"FAIL: недопустимый статус verification_matrix[{rk!r}]={vm.get(rk)!r}", file=sys.stderr)
            return 1

    cpa = obj.get("cohort_privacy_audit")
    if not isinstance(cpa, dict):
        print("FAIL: отсутствует cohort_privacy_audit", file=sys.stderr)
        return 1
    n = cpa.get("unique_patients", -1)
    min_k = cpa.get("min_k", -1)
    s_cnt = cpa.get("singleton_count", -1)
    p_max = cpa.get("prosecutor_max_risk", -1.0)
    p_avg = cpa.get("prosecutor_avg_risk", -1.0)
    j_max = cpa.get("journalist_max_risk", -1.0)
    j_avg = cpa.get("journalist_avg_risk", -1.0)
    m_risk = cpa.get("marketer_risk", -1.0)
    hist = cpa.get("class_size_histogram")
    if not _is_strict_int(n) or n < 0:
        print(f"FAIL: некорректное unique_patients={n!r}", file=sys.stderr)
        return 1
    if not _is_strict_int(s_cnt) or not (0 <= s_cnt <= n):
        print(f"FAIL: некорректное singleton_count={s_cnt!r} при N={n}", file=sys.stderr)
        return 1
    if n > 0 and (not _is_strict_int(min_k) or not (1 <= min_k <= n)):
        print(f"FAIL: некорректное min_k={min_k!r} при N={n}", file=sys.stderr)
        return 1
    if not all(_is_strict_num(v) for v in (p_avg, p_max, j_avg, j_max, m_risk)):
        print("FAIL: некорректные числовые поля рисков когорты", file=sys.stderr)
        return 1
    if not (0.0 <= p_avg <= p_max <= 1.0 + 1e-6) or not (0.0 <= j_avg <= j_max <= 1.0 + 1e-6):
        print("FAIL: нарушены границы статистических рисков (0 <= avg <= max <= 1)", file=sys.stderr)
        return 1
    if n > 0 and abs(m_risk - p_avg) > 1e-5:
        print(f"FAIL: marketer_risk ({m_risk}) != prosecutor_avg_risk ({p_avg})", file=sys.stderr)
        return 1
    if not isinstance(hist, dict):
        print("FAIL: отсутствует class_size_histogram", file=sys.stderr)
        return 1
    parsed_hist: Dict[int, int] = {}
    for hk, hv in hist.items():
        try:
            k_int = int(hk)
        except (TypeError, ValueError):
            print(f"FAIL: некорректный ключ class_size_histogram={hk!r}", file=sys.stderr)
            return 1
        if str(k_int) != str(hk) or k_int < 1 or not _is_strict_int(hv) or hv < 0:
            print(f"FAIL: недопустимая запись class_size_histogram[{hk!r}]={hv!r}", file=sys.stderr)
            return 1
        parsed_hist[k_int] = hv
    if sum(k * v for k, v in parsed_hist.items()) != n:
        print("FAIL: сумма class_size_histogram не совпадает с unique_patients", file=sys.stderr)
        return 1
    if n > 0:
        nonzero_ks = [k for k, v in parsed_hist.items() if v > 0]
        if not nonzero_ks or min(nonzero_ks) != min_k:
            print("FAIL: class_size_histogram не согласуется с min_k", file=sys.stderr)
            return 1
        if parsed_hist.get(1, 0) != s_cnt:
            print("FAIL: class_size_histogram['1'] не согласуется с singleton_count", file=sys.stderr)
            return 1
        if abs(float(p_max) - (1.0 / float(min_k))) > 1e-5:
            print(f"FAIL: prosecutor_max_risk ({p_max}) != 1/min_k (1/{min_k})", file=sys.stderr)
            return 1

    diag_st = vm.get("DIAGNOSTIC_INTEGRITY_TESTED")
    dip = obj.get("diagnostic_integrity_proof")
    if diag_st != "NOT_TESTED" and not isinstance(dip, dict):
        print("FAIL: отсутствует блок diagnostic_integrity_proof при выставленном статусе матрицы", file=sys.stderr)
        return 1
    if isinstance(dip, dict):
        ot = dip.get("objects_tested", 0)
        op = dip.get("objects_passed", 0)
        od_cnt = dip.get("objects_degraded", 0)
        omv = dip.get("outside_mask_violations", 0)
        max_hu = dip.get("max_abs_hu_delta_outside_mask", 0.0)
        ct_chk = dip.get("ct_rescale_checked", 0)
        ct_prs = dip.get("ct_rescale_preserved", 0)
        mr_chk = dip.get("mri_diffusion_checked", 0)
        mr_prs = dip.get("mri_diffusion_preserved", 0)
        pt_chk = dip.get("pet_suv_checked", 0)
        pt_prs = dip.get("pet_suv_preserved", 0)
        int_fields = (ot, op, od_cnt, omv, ct_chk, ct_prs, mr_chk, mr_prs, pt_chk, pt_prs)
        if (
            not all(_is_strict_int(x) and x >= 0 for x in int_fields)
            or not _is_strict_num(max_hu)
            or float(max_hu) < 0.0
            or (op + od_cnt != ot)
            or ct_prs > ct_chk
            or mr_prs > mr_chk
            or pt_prs > pt_chk
        ):
            print("FAIL: некорректные счётчики diagnostic_integrity_proof", file=sys.stderr)
            return 1
        if diag_st != "NOT_TESTED" and dip.get("status") != diag_st:
            print(f"FAIL: diagnostic_integrity_proof.status={dip.get('status')!r} != {diag_st!r}", file=sys.stderr)
            return 1
        if diag_st == "CHECKED_PASS":
            if (
                od_cnt != 0
                or omv != 0
                or float(max_hu) != 0.0
                or ct_prs != ct_chk
                or mr_prs != mr_chk
                or pt_prs != pt_chk
            ):
                print("FAIL: статус CHECKED_PASS при наличии деградаций, дельт HU или нарушений вне маски", file=sys.stderr)
                return 1

    # Fail-closed криптографическая проверка (без доверия самоподписанному ключу из JSON)
    sig_s = obj.get("signature_ed25519") or ""
    if not pub_hex and key_bytes is None and not allow_unsealed:
        print(
            "FAIL: не задан ключ проверки (--pub-hex или --key-hex/--key-file); "
            "для структурной проверки без ключа передайте --allow-unsealed",
            file=sys.stderr,
        )
        return 1

    body = {
        k: v
        for k, v in obj.items()
        if k not in ("integrity_seal", "signature_ed25519", "signing_pubkey_ed25519_hex")
    }
    body_bytes = canonical_json_bytes(body)

    if key_bytes is not None:
        iseal = obj.get("integrity_seal")
        got_hmac = str(iseal.get("hmac_sha256") or "").strip().lower() if isinstance(iseal, dict) else ""
        if not is_hex64(got_hmac):
            print("FAIL: отсутствует корректная печать integrity_seal.hmac_sha256", file=sys.stderr)
            return 1
        want_hmac = hmac.new(key_bytes, body_bytes, hashlib.sha256).hexdigest().lower()
        if not hmac.compare_digest(got_hmac, want_hmac):
            print("FAIL: печать integrity_seal.hmac_sha256 не подтверждена ключом", file=sys.stderr)
            return 1

    if pub_hex:
        if not sig_s:
            print("FAIL: задан --pub-hex, но подпись signature_ed25519 отсутствует", file=sys.stderr)
            return 1
        eff_pub = pub_hex.strip().lower()
        embed_pub = (obj.get("signing_pubkey_ed25519_hex") or "").strip().lower()
        if embed_pub and eff_pub != embed_pub:
            print("FAIL: signing_pubkey_ed25519_hex не совпадает с --pub-hex", file=sys.stderr)
            return 1
        if len(eff_pub) != 64:
            print("FAIL: некорректный формат --pub-hex", file=sys.stderr)
            return 1
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(eff_pub)).verify(b64url_decode(sig_s), body_bytes)
        except (ValueError, InvalidSignature):
            print("FAIL: подпись Ed25519 Evidence Package недействительна", file=sys.stderr)
            return 1
    elif sig_s:
        embed_pub = (obj.get("signing_pubkey_ed25519_hex") or "").strip().lower()
        if len(embed_pub) != 64:
            print("FAIL: некорректный встроенный signing_pubkey_ed25519_hex", file=sys.stderr)
            return 1
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(embed_pub)).verify(b64url_decode(sig_s), body_bytes)
        except (ValueError, InvalidSignature):
            print("FAIL: подпись Ed25519 Evidence Package недействительна", file=sys.stderr)
            return 1

    print(f"OK evidence_package={package_path.name} package_id={obj.get('package_id')} N={n} min_k={min_k}")
    return 0


def verify_act_99z(act_path: Path, belarus_stb: bool = False) -> int:
    """Проверяет АКТ_НЕОБРАТИМОГО_ОБЕЗЛИЧИВАНИЯ_99З.json Контура Б (Закон РБ № 99-З)."""
    if not act_path.is_file():
        print(f"FAIL: файл акта 99-З не найден: {act_path}", file=sys.stderr)
        return 1
    try:
        act = _loads_preserve_floats(act_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"FAIL: повреждён JSON акта 99-З ({act_path.name}): {exc}", file=sys.stderr)
        return 1
    if not isinstance(act, dict):
        print("FAIL: корень акта 99-З должен быть JSON-объектом", file=sys.stderr)
        return 1

    if act.get("schema") != "dicom.by/irreversible-act-99z/v1.0":
        print(f"FAIL: неизвестная схема акта 99-З: {act.get('schema')!r}", file=sys.stderr)
        return 1
    if act.get("contour") != "B_IRREVERSIBLE_99Z":
        print(f"FAIL: недопустимый контур в акте 99-З: {act.get('contour')!r}", file=sys.stderr)
        return 1
    required_true = (
        "ephemeral_key_destroyed_in_ram",
        "dates_shifted_113107",
        "exact_scan_time_scrubbed_000000",
        "age_90_plus_aggregated",
    )
    for k in required_true:
        if act.get(k) is not True:
            print(f"FAIL: обязательный инвариант Закона № 99-З {k} != true", file=sys.stderr)
            return 1
    if act.get("crosswalk_table_created") is not False:
        print("FAIL: при необратимом обезличивании 99-З crosswalk_table_created обязан быть false", file=sys.stderr)
        return 1

    got_seal = str(act.get("act_seal_digest") or "").lower()
    if not is_hex64(got_seal):
        print("FAIL: отсутствует 64-символьный act_seal_digest в акте 99-З", file=sys.stderr)
        return 1

    suite = str(act.get("crypto_suite") or "").upper()
    use_stb = belarus_stb or ("STB" in suite) or ("34.101.31" in suite) or ("BELT" in suite)
    body = {k: v for k, v in act.items() if k != "act_seal_digest"}
    canon_b = canonical_json_bytes(body)
    want_seal = belt_hash_stb_hex(canon_b).lower() if use_stb else hashlib.sha256(canon_b).hexdigest().lower()
    if not hmac.compare_digest(got_seal, want_seal):
        alg = "belt-hash СТБ 34.101.31" if use_stb else "SHA-256"
        print(f"FAIL: печать целостности акта 99-З ({alg}) не сходится (actual={want_seal}, act={got_seal})", file=sys.stderr)
        return 1

    print(
        f"OK act_99z={act_path.name} contour=B_IRREVERSIBLE_99Z "
        f"crypto={'stb-34.101.31' if use_stb else 'sha256'} key_destroyed=True crosswalk=False"
    )
    return 0


def verify_hipaa_cert(cert_path: Path) -> int:
    """Проверяет HIPAA_SAFE_HARBOR_CERTIFICATE.json Контура Б США (45 CFR § 164.514(b)(2) Safe Harbor)."""
    if not cert_path.is_file():
        print(f"FAIL: файл сертификата HIPAA Safe Harbor не найден: {cert_path}", file=sys.stderr)
        return 1
    try:
        hcert = _loads_preserve_floats(cert_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"FAIL: повреждён JSON сертификата HIPAA Safe Harbor ({cert_path.name}): {exc}", file=sys.stderr)
        return 1
    if not isinstance(hcert, dict):
        print("FAIL: корень сертификата HIPAA Safe Harbor должен быть JSON-объектом", file=sys.stderr)
        return 1

    if hcert.get("schema") != "dicom.by/hipaa-safe-harbor-cert/v1.0":
        print(f"FAIL: неизвестная схема сертификата HIPAA Safe Harbor: {hcert.get('schema')!r}", file=sys.stderr)
        return 1
    if hcert.get("contour") != "B_HIPAA_SAFE_HARBOR_164_514_B2":
        print(f"FAIL: недопустимый контур в сертификате HIPAA Safe Harbor: {hcert.get('contour')!r}", file=sys.stderr)
        return 1

    required_true = (
        "ephemeral_key_destroyed_in_ram",
        "dates_generalized_year_only_164_514_b2_i_C",
        "exact_scan_time_scrubbed_000000",
        "ages_over_89_aggregated_90_plus",
        "identifiers_18_removed",
    )
    for k in required_true:
        if hcert.get(k) is not True:
            print(f"FAIL: обязательный инвариант 45 CFR § 164.514(b)(2) {k} != true", file=sys.stderr)
            return 1
    for k_false in ("crosswalk_table_created", "reidentification_code_retained_164_514_c"):
        if hcert.get(k_false) is not False:
            print(f"FAIL: при HIPAA Safe Harbor (§ 164.514(c)) поле {k_false} обязано быть false", file=sys.stderr)
            return 1

    got_seal = str(hcert.get("cert_seal_sha256") or "").lower()
    if not is_hex64(got_seal):
        print("FAIL: отсутствует 64-символьный cert_seal_sha256 в сертификате HIPAA Safe Harbor", file=sys.stderr)
        return 1

    body = {k: v for k, v in hcert.items() if k != "cert_seal_sha256"}
    want_seal = hashlib.sha256(canonical_json_bytes(body)).hexdigest().lower()
    if not hmac.compare_digest(got_seal, want_seal):
        print(
            f"FAIL: печать целостности HIPAA Safe Harbor (SHA-256) не сходится (actual={want_seal}, cert={got_seal})",
            file=sys.stderr,
        )
        return 1

    print(
        f"OK hipaa_cert={cert_path.name} contour=B_HIPAA_SAFE_HARBOR_164_514_B2 "
        "crypto=sha256 year_only_dates=True age_90_plus=True key_destroyed=True crosswalk=False"
    )
    return 0


def run_selftest() -> int:
    """Встроенная калибровка саботажем и КАТ СТБ 34.101.31 / 34.101.47."""
    # 1. КАТ СТБ 34.101.31 belt-hash (А.23-1/2/3) и СТБ 34.101.47 belt-hmac (Б.1-2)
    if belt_hash_stb_hex(_BELT_H[:13]) != "abef9725d4c5a83597a367d14494cc2542f20f659ddfecc961a3ec550cba8c75":
        print("SELFTEST FAIL: belt-hash A.23-1 mismatch", file=sys.stderr)
        return 1
    if belt_hash_stb_hex(_BELT_H[:32]) != "749e4c3653aece5e48db4761227742eb6dbe13f4a80f7beff1a9cf8d10ee7786":
        print("SELFTEST FAIL: belt-hash A.23-2 mismatch", file=sys.stderr)
        return 1
    if belt_hash_stb_hex(_BELT_H[:48]) != "9d02ee446fb6a29fe5c982d4b13af9d3e90861bc4cef27cf306bfb0b174a154a":
        print("SELFTEST FAIL: belt-hash A.23-3 mismatch", file=sys.stderr)
        return 1
    if belt_hmac_stb_hex(_BELT_H[128:160], _BELT_H[192:224]) != "41ffe8645aec0612e952d2cdf8dd508f3e4a1d9b53f6a1db293b19fe76b1879f":
        print("SELFTEST FAIL: belt-hmac B.1-2 mismatch", file=sys.stderr)
        return 1

    # 2. Позитивный + саботаж-тест verify_act_99z через временный файл
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        act_obj: Dict[str, Any] = {
            "schema": "dicom.by/irreversible-act-99z/v1.0",
            "contour": "B_IRREVERSIBLE_99Z",
            "crypto_suite": "STB-34.101.31-belt-34.101.45-bign",
            "ephemeral_key_destroyed_in_ram": True,
            "crosswalk_table_created": False,
            "dates_shifted_113107": True,
            "exact_scan_time_scrubbed_000000": True,
            "age_90_plus_aggregated": True,
        }
        act_obj["act_seal_digest"] = belt_hash_stb_hex(canonical_json_bytes(act_obj))
        act_file = Path(td) / "АКТ_НЕОБРАТИМОГО_ОБЕЗЛИЧИВАНИЯ_99З.json"
        act_file.write_text(json.dumps(act_obj, ensure_ascii=False, indent=2), encoding="utf-8")
        if verify_act_99z(act_file, belarus_stb=True) != 0:
            print("SELFTEST FAIL: valid act_99z rejected", file=sys.stderr)
            return 1
        # Саботаж: подмена crosswalk_table_created -> True обязана завершиться отказом!
        bad_obj = dict(act_obj)
        bad_obj["crosswalk_table_created"] = True
        act_file.write_text(json.dumps(bad_obj, ensure_ascii=False, indent=2), encoding="utf-8")
        if verify_act_99z(act_file, belarus_stb=True) == 0:
            print("SELFTEST FAIL: tampered act_99z was NOT rejected!", file=sys.stderr)
            return 1

        # 3. Позитивный + саботаж-тест verify_hipaa_cert (45 CFR § 164.514(b)(2))
        hipaa_obj: Dict[str, Any] = {
            "schema": "dicom.by/hipaa-safe-harbor-cert/v1.0",
            "contour": "B_HIPAA_SAFE_HARBOR_164_514_B2",
            "crypto_suite": "SHA256-HMAC-AES256GCM-ED25519",
            "ephemeral_key_destroyed_in_ram": True,
            "reidentification_code_retained_164_514_c": False,
            "crosswalk_table_created": False,
            "dates_generalized_year_only_164_514_b2_i_C": True,
            "exact_scan_time_scrubbed_000000": True,
            "ages_over_89_aggregated_90_plus": True,
            "identifiers_18_removed": True,
        }
        hipaa_obj["cert_seal_sha256"] = hashlib.sha256(canonical_json_bytes(hipaa_obj)).hexdigest().lower()
        hipaa_file = Path(td) / "HIPAA_SAFE_HARBOR_CERTIFICATE.json"
        hipaa_file.write_text(json.dumps(hipaa_obj, ensure_ascii=False, indent=2), encoding="utf-8")
        if verify_hipaa_cert(hipaa_file) != 0:
            print("SELFTEST FAIL: valid hipaa_cert rejected", file=sys.stderr)
            return 1
        bad_hipaa = dict(hipaa_obj)
        bad_hipaa["reidentification_code_retained_164_514_c"] = True
        hipaa_file.write_text(json.dumps(bad_hipaa, ensure_ascii=False, indent=2), encoding="utf-8")
        if verify_hipaa_cert(hipaa_file) == 0:
            print("SELFTEST FAIL: tampered hipaa_cert was NOT rejected!", file=sys.stderr)
            return 1

    print("OK dicom_by_verify.py SELFTEST PASS (STB 34.101.31/47 KAT + 99-Z Act & HIPAA Safe Harbor positive & sabotage gates)")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Независимый открытый верификатор DICOM.BY (MIT)")
    p.add_argument("--cert", type=Path, help="Путь к сертификату *.deid.json или *.refused.json")
    p.add_argument("--refusal-cert", type=Path, help="Синоним --cert <file> --expect-refused")
    p.add_argument("--input", type=Path, dest="input_dcm", help="Опциональный входной DICOM для парной сверки обезличивания")
    p.add_argument("--key-hex", default="", help="Ключ учреждения в виде hex-строки (>=32 hex символов)")
    p.add_argument("--key-file", type=Path, help="Путь к файлу ключа (64-символьный hex или 32-байтовый ключ)")
    p.add_argument("--allow-unsealed", action="store_true", help="Проверить хэши и структуру без проверки HMAC-печати")
    p.add_argument("--expect-refused", action="store_true", help="Ожидать валидную подписанную запись об отказе (.refused.json)")
    p.add_argument("--belarus-stb", action="store_true", help="Проверить алгоритмы СТБ 34.101.31-2020 (belt-hash / belt-hmac) редакции DICOM.BY - БЕЛАРУСЬ")
    p.add_argument("--act-99z", type=Path, help="Путь к АКТ_НЕОБРАТИМОГО_ОБЕЗЛИЧИВАНИЯ_99З.json (Контур Б, Закон РБ № 99-З)")
    p.add_argument("--hipaa-cert", type=Path, help="Путь к HIPAA_SAFE_HARBOR_CERTIFICATE.json (Контур Б США, 45 CFR § 164.514(b)(2))")
    p.add_argument("--selftest", action="store_true", help="Выполнить встроенную самопроверку КАТ СТБ 34.101.31/47 и калибровку саботажем")
    p.add_argument("--audit", type=Path, help="Путь к журналу аудита шлюза (*.jsonl)")
    p.add_argument("--audit-head", default="", help="Ожидаемый SHA-256 вершины (последней записи) журнала аудита")
    p.add_argument("--audit-head-file", type=Path, help="Путь к файлу вершины журнала (*.jsonl.head.json)")
    p.add_argument("--manifest", "--update-manifest", dest="manifest", type=Path, help="Путь к windows-x64.json")
    p.add_argument("--evidence", type=Path, help="Путь к паспорту релиза RELEASE_MANIFEST.json / release-manifest.json")
    p.add_argument("--evidence-package", type=Path, help="Путь к внешнему пакету доказательств EVIDENCE_PACKAGE_PUBLIC.json (1.5.0)")
    p.add_argument("--admission", type=Path, help="Путь к admission_v12.json (или v11..v5) для сверки обоих хэшей")
    p.add_argument("--policies-dir", type=Path, help="Каталог standard/ для сверки всех опубликованных политик PS3.15")
    p.add_argument("--docs-dir", type=Path, help="Каталог docs/ для сверки DICOM_CONFORMANCE_STATEMENT.md и KEY_LIFECYCLE_AND_PROVENANCE.md")
    p.add_argument("--sbom", type=Path, help="Путь к CycloneDX SBOM (*.cdx.json) для сверки SHA-256")
    p.add_argument("--pub-hex", default=None, help="Публичный ключ Ed25519 (hex)")
    args = p.parse_args(argv)

    if args.selftest:
        return run_selftest()

    key_bytes = None
    try:
        if args.key_hex:
            cleaned_hex = args.key_hex.strip()
            if cleaned_hex.lower().startswith("0x"):
                cleaned_hex = cleaned_hex[2:]
            key_bytes = bytes.fromhex(cleaned_hex)
            if len(key_bytes) < 16:
                raise ValueError(f"Ключ --key-hex короче 16 байт ({len(key_bytes)} байт)")
        elif args.key_file:
            key_bytes = load_key_file_bytes(args.key_file)
    except ValueError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2

    ran_any = False
    rc_out = 0

    if args.cert:
        ran_any = True
        rc = verify_cert(
            args.cert,
            key_bytes,
            allow_unsealed=args.allow_unsealed,
            expect_refused=args.expect_refused,
            admission_path=args.admission,
            input_dcm_path=args.input_dcm,
            belarus_stb=args.belarus_stb,
        )
        rc_out = max(rc_out, rc)

    if args.refusal_cert:
        ran_any = True
        rc = verify_cert(
            args.refusal_cert,
            key_bytes,
            allow_unsealed=args.allow_unsealed,
            expect_refused=True,
            admission_path=args.admission,
            belarus_stb=args.belarus_stb,
        )
        rc_out = max(rc_out, rc)

    if args.act_99z:
        ran_any = True
        rc_out = max(rc_out, verify_act_99z(args.act_99z, belarus_stb=args.belarus_stb))

    if args.hipaa_cert:
        ran_any = True
        rc_out = max(rc_out, verify_hipaa_cert(args.hipaa_cert))

    if args.audit:
        ran_any = True
        eff_head = args.audit_head.strip()
        if not eff_head and args.evidence:
            if not args.evidence.is_file():
                sys.stderr.write(f"ОШИБКА: файл --evidence не найден для привязки audit head: {args.evidence}\n")
                return 2
            try:
                ev_o = json.loads(args.evidence.read_text(encoding="utf-8"))
                eff_head = str((ev_o.get("supply_chain") or {}).get("sample_audit_head_sha256") or "")
            except (OSError, json.JSONDecodeError, TypeError, AttributeError) as exc:
                sys.stderr.write(f"ОШИБКА: повреждён манифест --evidence ({args.evidence}): {exc}\n")
                return 2
        rc_out = max(
            rc_out,
            verify_audit(
                args.audit,
                key_bytes=key_bytes,
                allow_unsealed=args.allow_unsealed,
                expect_head_sha256=eff_head,
                head_file_path=args.audit_head_file,
                belarus_stb=args.belarus_stb,
            ),
        )

    eff_pub_hex = args.pub_hex or UPDATE_ED25519_PUB_HEX

    if args.manifest:
        ran_any = True
        rc_out = max(rc_out, verify_manifest(args.manifest, eff_pub_hex))

    if args.evidence:
        ran_any = True
        rc_out = max(
            rc_out,
            verify_evidence(args.evidence, args.admission, args.policies_dir, args.sbom, eff_pub_hex, docs_dir=args.docs_dir),
        )

    if args.evidence_package:
        ran_any = True
        rc_out = max(
            rc_out,
            verify_evidence_package(
                args.evidence_package,
                pub_hex=args.pub_hex,
                key_bytes=key_bytes,
                allow_unsealed=args.allow_unsealed,
            ),
        )

    if ran_any:
        return rc_out

    p.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
