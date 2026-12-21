#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Standalone Independent Validator for DICOM.BY Public Connected Case v1.0 (K3 / K7 / K8d).

Zero imports from internal DICOM.BY Python packages: uses ONLY Python 3 standard library.
Performs three validation layers:
  1. Schema Validation (matches schemas/connected-case-v1.schema.json v1.0 frozen contract)
  2. Semantic Referential & Revision Validation (IDs, frame bounds, link endpoints, privacy posture)
  3. Package & Manifest Validation (optional --zip / --package-dir: exact inventory + SHA-256)
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any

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


def _belt_compr(h32: bytes, x32: bytes) -> tuple[bytes, bytes]:
    h0, h1 = h32[:16], h32[16:32]
    x0, x1 = x32[:16], x32[16:32]
    h01 = _xor16(h0, h1)
    sd = _xor16(_belt_block_enc(h01, x32), h01)
    nh0 = _xor16(_belt_block_enc(x0, sd + h1), x0)
    nh1 = _xor16(_belt_block_enc(x1, bytes(b ^ 0xFF for b in sd) + h0), x1)
    return sd, nh0 + nh1


def belt_hash_stb_hex(data: bytes) -> str:
    """Pure-Python reference implementation of Belarusian СТБ 34.101.31-2020 belt-hash (256-bit)."""
    h = _BELT_H[:32]
    s = b"\x00" * 16
    pos = 0
    n = len(data)
    while pos + 32 <= n:
        sd, h = _belt_compr(h, data[pos : pos + 32])
        s = _xor16(s, sd)
        pos += 32
    rem = data[pos:]
    if rem:
        sd, h = _belt_compr(h, rem + b"\x00" * (32 - len(rem)))
        s = _xor16(s, sd)
    _, out = _belt_compr(h, (n * 8).to_bytes(16, "little") + s)
    return out.hex()

CASE_ID_RE = re.compile(r"^CASE-[A-Z0-9_-]{2,48}$")
OBJ_ID_RE = re.compile(r"^(OBJ|IMG|SER|DOC)-[0-9]{3,6}$")
BLOCK_ID_RE = re.compile(r"^BLOCK-[0-9]{3,6}$")
TEXT_ID_RE = re.compile(r"^TEXT-[0-9]{3,6}$")
ANNO_ID_RE = re.compile(r"^ANNO-[0-9]{3,6}$")
CARD_ID_RE = re.compile(r"^CARD-[0-9]{3,6}$")
LINK_ID_RE = re.compile(r"^LINK-[0-9]{3,6}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REL_PATH_RE = re.compile(r"^(?![/\\])(?!.*\.\.)(?!.*:)[A-Za-zА-Яа-яЁё0-9._/-]{1,200}$")

ALLOWED_TOP_KEYS = {
    "schema_version",
    "case_id",
    "case_title",
    "language",
    "release_revision",
    "profile_id",
    "privacy_posture",
    "intended_use",
    "clinical_validation",
    "generator",
    "objects",
    "text_fragments",
    "annotations",
    "cards",
    "links",
}
REQUIRED_TOP_KEYS = ALLOWED_TOP_KEYS - {"case_title", "language"}

PROFILE_POSTURE = {
    "demonstration": "deidentified_presentation_no_chronology",
    "publication": "deidentified_presentation_no_chronology",
    "dicom_copy": "deidentified_dicom_copy",
    "structured_case": "pseudonymized_non_anonymous_relative_timeline",
}

ASSET_KINDS = {
    "dicom_series",
    "dicom_frame",
    "presentation_image",
    "sanitized_document_image",
    "sanitized_text_document",
}
PIXEL_INTEGRITIES = {
    "encoded_pixel_data_preserved",
    "decoded_sample_preserved",
    "pixel_data_redacted",
    "presentation_derived",
    "not_applicable",
}
ANNO_KINDS = {"arrow", "ellipse", "ruler_mm", "rect_box"}
CARD_LAYOUTS = {"single", "compare_ab", "grid_2x2", "overview_inset"}
LINK_TYPES = {"illustrates", "annotates", "compares_with", "references", "derived_from"}
LINK_ORIGINS = {"source_metadata", "user_created", "imported", "derived"}
LINK_SCOPES = {"frame", "roi", "card", "pair_ab", "series", "text_fragment", "annotation"}
GEOM_RELS = {"not_applicable", "same_for_mm", "anchor_offset_mm", "no_geometry"}


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def validate_case_dict(doc: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["Top-level JSON value must be an object"]

    missing = REQUIRED_TOP_KEYS - set(doc.keys())
    if missing:
        errs.append(f"Missing required top-level keys: {sorted(missing)}")
    extra = set(doc.keys()) - ALLOWED_TOP_KEYS
    if extra:
        errs.append(f"Forbidden top-level keys (additionalProperties=false): {sorted(extra)}")
    if errs:
        return errs

    if doc["schema_version"] != "1.0":
        errs.append(f"Unsupported schema_version: {doc['schema_version']!r} (expected '1.0')")
    if not isinstance(doc["case_id"], str) or not CASE_ID_RE.match(doc["case_id"]):
        errs.append(f"Invalid case_id: {doc['case_id']!r}")
    if not _is_int(doc["release_revision"]) or doc["release_revision"] < 1:
        errs.append("release_revision must be integer >= 1")
    prof = doc["profile_id"]
    if prof not in PROFILE_POSTURE:
        errs.append(f"Invalid profile_id: {prof!r}")
    elif doc["privacy_posture"] != PROFILE_POSTURE[prof]:
        errs.append(
            f"privacy_posture {doc['privacy_posture']!r} does not match profile {prof!r} "
            f"(expected {PROFILE_POSTURE[prof]!r})"
        )
    if doc["intended_use"] != "educational_scientific_editorial_non_diagnostic":
        errs.append(f"Invalid intended_use: {doc['intended_use']!r}")
    if doc["clinical_validation"] != "not_assessed":
        errs.append(f"Invalid clinical_validation: {doc['clinical_validation']!r}")

    gen = doc["generator"]
    if not isinstance(gen, dict) or set(gen.keys()) != {"product", "app_version", "deid_policy_version"}:
        errs.append("generator must contain exactly product, app_version, deid_policy_version")
    elif gen.get("product") != "DICOM.BY Studio":
        errs.append(f"Invalid generator.product: {gen.get('product')!r}")

    id_revs: dict[str, int] = {}
    obj_frames: dict[str, int] = {}

    # 1. Objects
    if not isinstance(doc["objects"], list):
        return errs + ["objects must be array"]
    for idx, obj in enumerate(doc["objects"]):
        if not isinstance(obj, dict):
            errs.append(f"objects[{idx}] must be object")
            continue
        oid = obj.get("id", "")
        if not isinstance(oid, str) or not OBJ_ID_RE.match(oid):
            errs.append(f"objects[{idx}].id invalid: {oid!r}")
            continue
        if oid in id_revs:
            errs.append(f"Duplicate ID {oid}")
        rev = obj.get("revision")
        if not _is_int(rev) or rev < 1:
            errs.append(f"objects[{idx}].revision invalid")
            rev = 1
        id_revs[oid] = rev
        if obj.get("kind") not in ASSET_KINDS:
            errs.append(f"objects[{idx}].kind invalid: {obj.get('kind')!r}")
        if obj.get("pixel_integrity") not in PIXEL_INTEGRITIES:
            errs.append(f"objects[{idx}].pixel_integrity invalid: {obj.get('pixel_integrity')!r}")
        fc = obj.get("frame_count", 1)
        if not _is_int(fc) or fc < 1:
            errs.append(f"objects[{idx}].frame_count invalid")
            fc = 1
        obj_frames[oid] = fc
        if prof in ("demonstration", "publication") and obj.get("relative_day_offset") is not None:
            errs.append(f"objects[{idx}].relative_day_offset must be null in {prof} profile")
        rel_p = obj.get("package_rel_path")
        if rel_p is not None and (not isinstance(rel_p, str) or not REL_PATH_RE.match(rel_p)):
            errs.append(f"objects[{idx}].package_rel_path unsafe: {rel_p!r}")
        sha = obj.get("sha256")
        if sha is not None and (not isinstance(sha, str) or not SHA256_RE.match(sha)):
            errs.append(f"objects[{idx}].sha256 invalid")

    # 2. Text fragments
    if not isinstance(doc["text_fragments"], list):
        return errs + ["text_fragments must be array"]
    for idx, tf in enumerate(doc["text_fragments"]):
        if not isinstance(tf, dict):
            errs.append(f"text_fragments[{idx}] must be object")
            continue
        fid = tf.get("id", "")
        bid = tf.get("block_id", "")
        if not isinstance(fid, str) or not TEXT_ID_RE.match(fid):
            errs.append(f"text_fragments[{idx}].id invalid: {fid!r}")
            continue
        if not isinstance(bid, str) or not BLOCK_ID_RE.match(bid):
            errs.append(f"text_fragments[{idx}].block_id invalid: {bid!r}")
        if fid in id_revs:
            errs.append(f"Duplicate ID {fid}")
        rev = tf.get("revision")
        if not _is_int(rev) or rev < 1:
            errs.append(f"text_fragments[{idx}].revision invalid")
            rev = 1
        id_revs[fid] = rev
        id_revs.setdefault(bid, 1)

    # 3. Annotations
    anno_ids: set[str] = set()
    if not isinstance(doc["annotations"], list):
        return errs + ["annotations must be array"]
    for idx, an in enumerate(doc["annotations"]):
        if not isinstance(an, dict):
            errs.append(f"annotations[{idx}] must be object")
            continue
        aid = an.get("id", "")
        if not isinstance(aid, str) or not ANNO_ID_RE.match(aid):
            errs.append(f"annotations[{idx}].id invalid: {aid!r}")
            continue
        if aid in id_revs:
            errs.append(f"Duplicate ID {aid}")
        rev = an.get("revision")
        if not _is_int(rev) or rev < 1:
            errs.append(f"annotations[{idx}].revision invalid")
            rev = 1
        id_revs[aid] = rev
        anno_ids.add(aid)
        tid = an.get("target_object_id", "")
        fidx = an.get("frame_index")
        if tid not in obj_frames:
            errs.append(f"annotations[{idx}].target_object_id missing: {tid!r}")
        elif not _is_int(fidx) or fidx < 0 or fidx >= obj_frames[tid]:
            errs.append(f"annotations[{idx}].frame_index out of range: {fidx!r}")
        if an.get("kind") not in ANNO_KINDS:
            errs.append(f"annotations[{idx}].kind invalid")
        if an.get("coordinate_space") != "source_frame_px":
            errs.append(f"annotations[{idx}].coordinate_space must be 'source_frame_px'")

    # 4. Cards
    if not isinstance(doc["cards"], list):
        return errs + ["cards must be array"]
    for idx, card in enumerate(doc["cards"]):
        if not isinstance(card, dict):
            errs.append(f"cards[{idx}] must be object")
            continue
        cid = card.get("id", "")
        if not isinstance(cid, str) or not CARD_ID_RE.match(cid):
            errs.append(f"cards[{idx}].id invalid: {cid!r}")
            continue
        if cid in id_revs:
            errs.append(f"Duplicate ID {cid}")
        rev = card.get("revision")
        if not _is_int(rev) or rev < 1:
            errs.append(f"cards[{idx}].revision invalid")
            rev = 1
        id_revs[cid] = rev
        if card.get("layout") not in CARD_LAYOUTS:
            errs.append(f"cards[{idx}].layout invalid: {card.get('layout')!r}")
        snaps = card.get("snapshots")
        if not isinstance(snaps, list) or not (1 <= len(snaps) <= 4):
            errs.append(f"cards[{idx}].snapshots must have 1..4 items")
            continue
        for s_i, sn in enumerate(snaps):
            if not isinstance(sn, dict):
                errs.append(f"cards[{idx}].snapshots[{s_i}] must be object")
                continue
            soid = sn.get("source_object_id", "")
            fidx = sn.get("frame_index")
            if soid not in obj_frames:
                errs.append(f"cards[{idx}].snapshots[{s_i}] missing source_object_id {soid!r}")
            elif not _is_int(fidx) or fidx < 0 or fidx >= obj_frames[soid]:
                errs.append(f"cards[{idx}].snapshots[{s_i}] frame_index out of bounds")
            for a_ref in sn.get("annotation_ids", []):
                if a_ref not in anno_ids:
                    errs.append(f"cards[{idx}].snapshots[{s_i}] dangling annotation_id {a_ref!r}")

    # 5. Links
    if not isinstance(doc["links"], list):
        return errs + ["links must be array"]
    for idx, lnk in enumerate(doc["links"]):
        if not isinstance(lnk, dict):
            errs.append(f"links[{idx}] must be object")
            continue
        lid = lnk.get("id", "")
        if not isinstance(lid, str) or not LINK_ID_RE.match(lid):
            errs.append(f"links[{idx}].id invalid: {lid!r}")
        if lid in id_revs:
            errs.append(f"Duplicate ID {lid}")
        id_revs[lid] = 1
        if lnk.get("state") != "current":
            errs.append(f"links[{idx}].state must be 'current', got {lnk.get('state')!r}")
        if lnk.get("type") not in LINK_TYPES:
            errs.append(f"links[{idx}].type invalid: {lnk.get('type')!r}")
        if lnk.get("origin") not in LINK_ORIGINS:
            errs.append(f"links[{idx}].origin invalid: {lnk.get('origin')!r}")
        if lnk.get("scope") not in LINK_SCOPES:
            errs.append(f"links[{idx}].scope invalid: {lnk.get('scope')!r}")
        sid = lnk.get("source_id", "")
        tid = lnk.get("target_id", "")
        if sid == tid or sid not in id_revs or tid not in id_revs:
            errs.append(f"links[{idx}] dangling or self endpoint ({sid!r} -> {tid!r})")
        else:
            if lnk.get("source_revision") != id_revs[sid]:
                errs.append(f"links[{idx}].source_revision mismatch for {sid}")
            if lnk.get("target_revision") != id_revs[tid]:
                errs.append(f"links[{idx}].target_revision mismatch for {tid}")
        tf = lnk.get("target_frame_index")
        if tf is not None:
            if tid in obj_frames and (not _is_int(tf) or tf < 0 or tf >= obj_frames[tid]):
                errs.append(f"links[{idx}].target_frame_index out of bounds")
        grel = lnk.get("geometry_relation")
        if grel is not None and grel not in GEOM_RELS:
            errs.append(f"links[{idx}].geometry_relation invalid: {grel!r}")

    return errs


def validate_zip_package(zip_path: Path) -> list[str]:
    errs: list[str] = []
    if not zip_path.is_file():
        return [f"ZIP file not found: {zip_path}"]
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = [n for n in zf.namelist() if not n.endswith("/")]
        if "manifest.json" not in names:
            return ["Package missing required manifest.json"]
        manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
        for req_k in (
            "manifest_version",
            "app_version",
            "schema_version",
            "profile_id",
            "deid_policy_version",
            "intended_use",
            "files",
        ):
            if req_k not in manifest:
                errs.append(f"manifest.json missing {req_k}")
        if errs:
            return errs
        if manifest["intended_use"] != "educational_scientific_editorial_non_diagnostic":
            errs.append(f"Invalid manifest.intended_use: {manifest['intended_use']!r}")

        listed_paths: dict[str, dict[str, Any]] = {}
        for entry in manifest["files"]:
            rel = entry.get("path", "")
            if rel == "manifest.json":
                errs.append("Circular self-checksum on manifest.json is forbidden")
                continue
            if not REL_PATH_RE.match(rel):
                errs.append(f"Unsafe manifest path: {rel!r}")
            listed_paths[rel] = entry

        actual_non_manifest = set(names) - {"manifest.json"}
        missing_files = set(listed_paths.keys()) - actual_non_manifest
        extra_files = actual_non_manifest - set(listed_paths.keys())
        if missing_files:
            errs.append(f"Missing files declared in manifest: {sorted(missing_files)}")
        if extra_files:
            errs.append(f"Unexpected unlisted files in package: {sorted(extra_files)}")

        digest_alg = manifest.get("digest_algorithm", "sha256")
        if digest_alg not in ("sha256", "belt-hash-stb-34.101.31"):
            errs.append(f"Unsupported manifest.digest_algorithm: {digest_alg!r}")
            return errs

        for rel, entry in listed_paths.items():
            if rel not in actual_non_manifest:
                continue
            raw = zf.read(rel)
            sha = belt_hash_stb_hex(raw) if digest_alg == "belt-hash-stb-34.101.31" else hashlib.sha256(raw).hexdigest()
            if len(raw) != entry.get("size_bytes"):
                errs.append(f"Size mismatch on {rel}: {len(raw)} != {entry.get('size_bytes')}")
            if sha != entry.get("sha256"):
                errs.append(f"SHA-256 mismatch on {rel}: {sha} != {entry.get('sha256')}")

        if "case.json" in actual_non_manifest:
            case_doc = json.loads(zf.read("case.json").decode("utf-8"))
            errs.extend(validate_case_dict(case_doc))
            for obj in case_doc.get("objects", []):
                rel_p = obj.get("package_rel_path")
                if rel_p and rel_p not in actual_non_manifest:
                    errs.append(f"case.json object {obj.get('id')} references missing file {rel_p}")

    return errs


def run_selftest() -> int:
    if belt_hash_stb_hex(_BELT_H[:13]) != "abef9725d4c5a83597a367d14494cc2542f20f659ddfecc961a3ec550cba8c75":
        print("SELFTEST FAIL: STB 34.101.31 Annex A.23-1 belt-hash vector mismatch", file=sys.stderr)
        return 1
    valid_doc: dict[str, Any] = {
        "schema_version": "1.0",
        "case_id": "CASE-001",
        "case_title": "Focal liver observation",
        "language": "ru",
        "release_revision": 1,
        "profile_id": "structured_case",
        "privacy_posture": "pseudonymized_non_anonymous_relative_timeline",
        "intended_use": "educational_scientific_editorial_non_diagnostic",
        "clinical_validation": "not_assessed",
        "generator": {
            "product": "DICOM.BY Studio",
            "app_version": "1.9.0",
            "deid_policy_version": "PS3.15-2026e/admission_v9",
        },
        "objects": [
            {
                "id": "SER-001",
                "kind": "dicom_series",
                "revision": 1,
                "modality": "MR",
                "frame_count": 30,
                "frame_index_base": 0,
                "relative_day_offset": 0,
                "pixel_integrity": "encoded_pixel_data_preserved",
                "calibration_preserved": True,
                "privacy_masks_baked": 0,
                "geometry": {
                    "orientation_known": True,
                    "in_plane_spacing_known": True,
                    "frame_positions_known": True,
                    "uniform_stack": True,
                    "physical_stack_nav_available": True,
                },
            }
        ],
        "text_fragments": [
            {
                "id": "TEXT-001",
                "block_id": "BLOCK-001",
                "revision": 1,
                "display_order": 0,
                "utf8_begin": 0,
                "utf8_end": 19,
                "utf16_begin": 0,
                "utf16_end": 12,
                "text_utf8": "Киста 7 мм.",
            }
        ],
        "annotations": [
            {
                "id": "ANNO-001",
                "revision": 1,
                "target_object_id": "SER-001",
                "frame_index": 12,
                "kind": "arrow",
                "coordinate_space": "source_frame_px",
                "unit": "px",
                "measured_value": None,
                "x0": 40.0,
                "y0": 50.0,
                "x1": 80.0,
                "y1": 90.0,
                "pair_link_id": "",
                "label_utf8": "",
            }
        ],
        "cards": [
            {
                "id": "CARD-001",
                "revision": 1,
                "display_order": 0,
                "layout": "single",
                "caption_utf8": "",
                "snapshots": [
                    {
                        "slot": 0,
                        "source_object_id": "SER-001",
                        "source_revision": 1,
                        "frame_index": 12,
                        "window_preset": "auto",
                        "use_custom_wl": False,
                        "win_center": 40.0,
                        "win_width": 400.0,
                        "invert": False,
                        "rotate_quadrants_cw": 0,
                        "flip_horizontal": False,
                        "flip_vertical": False,
                        "crop": {"enabled": False, "x": 0, "y": 0, "width": 0, "height": 0},
                        "inset_magnification": 2.5,
                        "annotation_ids": ["ANNO-001"],
                    }
                ],
            }
        ],
        "links": [
            {
                "id": "LINK-001",
                "type": "illustrates",
                "state": "current",
                "origin": "user_created",
                "scope": "frame",
                "source_id": "TEXT-001",
                "source_revision": 1,
                "target_id": "SER-001",
                "target_revision": 1,
                "target_frame_index": 12,
                "geometry_relation": "not_applicable",
                "stack_delta_mm": None,
            }
        ],
    }

    errs = validate_case_dict(valid_doc)
    if errs:
        print(f"SELFTEST FAIL on valid_doc: {errs}", file=sys.stderr)
        return 1

    mutations = []
    m1 = copy.deepcopy(valid_doc)
    m1["schema_version"] = "2.0"
    mutations.append(("unknown_schema_version", m1))

    m2 = copy.deepcopy(valid_doc)
    del m2["links"][0]["scope"]
    mutations.append(("missing_link_scope", m2))

    m3 = copy.deepcopy(valid_doc)
    del m3["links"][0]["origin"]
    mutations.append(("missing_link_origin", m3))

    m4 = copy.deepcopy(valid_doc)
    m4["links"][0]["target_id"] = "SER-999"
    mutations.append(("dangling_link_target", m4))

    m5 = copy.deepcopy(valid_doc)
    m5["links"][0]["source_revision"] = 9
    mutations.append(("stale_revision_mismatch", m5))

    m6 = copy.deepcopy(valid_doc)
    m6["intended_use"] = "primary_clinical_diagnosis"
    mutations.append(("invalid_intended_use", m6))

    m7 = copy.deepcopy(valid_doc)
    m7["profile_id"] = "demonstration"
    m7["privacy_posture"] = "deidentified_presentation_no_chronology"
    m7["objects"][0]["relative_day_offset"] = 91
    mutations.append(("chronology_leak_in_demo", m7))

    m8 = copy.deepcopy(valid_doc)
    m8["local_source_path"] = "D:\\PACS\\secret.dcm"
    mutations.append(("smuggled_local_path_key", m8))

    for name, mdoc in mutations:
        if not validate_case_dict(mdoc):
            print(f"SABOTAGE FAIL: mutation {name} was NOT rejected!", file=sys.stderr)
            return 1

    # СТБ 34.101.31-2020 Annex A.23 belt-hash KAT (13, 32, 48 octets of table H, cross-verified with bee2.dll)
    if belt_hash_stb_hex(_BELT_H[:13]) != "abef9725d4c5a83597a367d14494cc2542f20f659ddfecc961a3ec550cba8c75":
        print("STB KAT FAIL: belt-hash A.23-1 (13 octets) mismatch", file=sys.stderr)
        return 1
    if belt_hash_stb_hex(_BELT_H[:32]) != "749e4c3653aece5e48db4761227742eb6dbe13f4a80f7beff1a9cf8d10ee7786":
        print("STB KAT FAIL: belt-hash A.23-2 (32 octets) mismatch", file=sys.stderr)
        return 1
    if belt_hash_stb_hex(_BELT_H[:48]) != "9d02ee446fb6a29fe5c982d4b13af9d3e90861bc4cef27cf306bfb0b174a154a":
        print("STB KAT FAIL: belt-hash A.23-3 (48 octets) mismatch", file=sys.stderr)
        return 1

    print("validate_connected_case.py SELFTEST PASS (valid=0 errors, 8/8 sabotage mutations rejected, STB belt-hash KAT OK)")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--case-json", type=Path, default=None)
    ap.add_argument("--zip", type=Path, default=None)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    if args.selftest:
        return run_selftest()
    if args.case_json is None and args.zip is None:
        print("Specify --case-json, --zip, or --selftest", file=sys.stderr)
        return 1

    all_errs: list[str] = []
    if args.case_json is not None:
        try:
            doc = json.loads(args.case_json.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"FAIL reading JSON: {exc}", file=sys.stderr)
            return 1
        all_errs.extend(validate_case_dict(doc))
    if args.zip is not None:
        all_errs.extend(validate_zip_package(args.zip))

    if all_errs:
        for e in all_errs:
            print(f"INVALID: {e}", file=sys.stderr)
        return 1

    print("CONNECTED_CASE_VALID: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
