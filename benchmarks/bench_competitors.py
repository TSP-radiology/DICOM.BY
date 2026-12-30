#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Open Reproducible Head-to-Head Benchmark: DICOM.BY vs Kitware dicom-anonymizer vs pydicom/deid vs Raw pydicom.

Executes inside the same workstation against:
  1. Open NCI TCIA Pseudo-PHI 237-object clinical cohort (`corpus/tcia_orig` + `tcia_cohort_237_manifest.json`)
  2. 5 Adversarial Clinical & Security Cases:
     - CT with burned-in pixel PHI (`IVANOV SERGEI 1978`)
     - Siemens SOMATOM Patient Protocol / Dose Report raster (PHI in top banner + dose table)
     - DICOM SR with Russian narrative PHI (`Петров Алексей, 1982 г.р.`) + eponym (`болезнь Паркинсона`)
     - RLE Lossless CT (Zero-Recompression bitstream check)
     - Malformed/Steganographic CT (`ModalityLUTSequence` + >HighBit hidden payload — fail-closed gate)
  3. Sabotage calibration: asserts the independent auditor catches raw un-anonymized PHI (fails closed).
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import numpy as np
import pydicom
from PIL import Image, ImageDraw
from pydicom.dataset import Dataset, FileDataset, FileMetaDataset
from pydicom.encaps import encapsulate
from pydicom.sequence import Sequence
from pydicom.uid import ExplicitVRLittleEndian, RLELossless, generate_uid

REPO = Path(__file__).resolve().parents[3]
PUBLIC_BENCH_KEY = "5a91c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff01"
GENERIC_SKIP = {
    "ANONYMIZED", "REMOVED", "MODIFIED", "UNMODIFIED", "UNKNOWN", "NONE", "NULL",
    "SIEMENS", "PHILIPS", "TOSHIBA", "CANON", "MEDICAL", "HOSPITAL", "CLINIC",
    "ORIGINAL", "PRIMARY", "AXIAL", "THORAX", "CHEST", "HEAD", "CT", "MR", "PT",
    "RADIOLOGY", "SERIES", "STUDY",
}
HEADER_PHI_TAGS = [
    ((0x0010, 0x0010), "PatientName"),
    ((0x0010, 0x0020), "PatientID"),
    ((0x0010, 0x0030), "PatientBirthDate"),
    ((0x0010, 0x1040), "PatientAddress"),
    ((0x0008, 0x0080), "InstitutionName"),
    ((0x0008, 0x0090), "ReferringPhysicianName"),
]


def detect_desktop_version() -> str:
    hdr = REPO / "apps" / "dicom_by_version.hpp"
    if hdr.is_file():
        m = re.search(r'DICOM_BY_GUI_VERSION_STR\s+"([^"]+)"', hdr.read_text("utf-8"))
        if m:
            return m.group(1)
    man = REPO / "RELEASE_MANIFEST.json"
    if man.is_file():
        return json.loads(man.read_text("utf-8"))["core"]["version"]
    return "1.0.0"


def _packbits(row_bytes: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(row_bytes), 128):
        seg = row_bytes[i : i + 128]
        out.append(len(seg) - 1)
        out.extend(seg)
    if len(out) % 2 == 1:
        out.append(0x80)
    return bytes(out)


def _encode_rle_u16(arr: np.ndarray) -> bytes:
    hi = np.ascontiguousarray((arr >> 8).astype(np.uint8)).tobytes()
    lo = np.ascontiguousarray((arr & 0xFF).astype(np.uint8)).tobytes()
    s1, s2 = _packbits(hi), _packbits(lo)
    off1 = 64
    hdr = [2, off1, off1 + len(s1)] + [0] * 13
    return encapsulate([struct.pack("<16I", *hdr) + s1 + s2])


def _save_ct(path: Path, arr: np.ndarray, pid: str, pname: str, dob: str, burned: str, extra_mlut: bool = False) -> None:
    meta = FileMetaDataset()
    meta.MediaStorageSOPClassUID = "1.2.840.10008.5.1.4.1.1.2"
    meta.MediaStorageSOPInstanceUID = generate_uid()
    meta.TransferSyntaxUID = ExplicitVRLittleEndian
    ds = FileDataset(str(path), {}, file_meta=meta, preamble=b"\0" * 128)
    ds.SOPClassUID, ds.SOPInstanceUID = meta.MediaStorageSOPClassUID, meta.MediaStorageSOPInstanceUID
    ds.StudyInstanceUID, ds.SeriesInstanceUID = generate_uid(), generate_uid()
    ds.Modality, ds.Manufacturer = "CT", "SIEMENS"
    ds.PatientName, ds.PatientID, ds.PatientBirthDate = pname, pid, dob
    ds.StudyDate, ds.StudyTime = "20260410", "120000"
    ds.Rows, ds.Columns = arr.shape[0], arr.shape[1]
    ds.SamplesPerPixel, ds.PhotometricInterpretation = 1, "MONOCHROME2"
    ds.BitsAllocated, ds.BitsStored, ds.HighBit, ds.PixelRepresentation = 16, 12, 11, 0
    ds.RescaleIntercept, ds.RescaleSlope = "-1024", "1"
    ds.WindowCenter, ds.WindowWidth = "40", "400"
    ds.BurnedInAnnotation = burned
    ds.PixelData = arr.tobytes()
    if extra_mlut:
        mlut = Dataset()
        mlut.LUTDescriptor, mlut.ModalityLUTType, mlut.LUTData = [256, 0, 16], "HU", bytes(512)
        ds.ModalityLUTSequence = Sequence([mlut])
    ds.save_as(str(path), write_like_original=False)


def build_adversarial_cases(adv_dir: Path) -> dict[str, dict]:
    adv_dir.mkdir(parents=True, exist_ok=True)
    meta_info = {}

    # 1. Burned-in CT PHI
    rng = np.random.default_rng(20261130)
    arr1 = np.clip(rng.normal(1040.0, 10.0, size=(256, 256)), 800, 1300).astype(np.uint16)
    mask_phi = Image.new("L", (256, 256), 0)
    ImageDraw.Draw(mask_phi).text((16, 16), "IVANOV SERGEI 1978", fill=255)
    phi_bool = np.asarray(mask_phi) > 100
    arr1[phi_bool] = 2800
    p1 = adv_dir / "adv1_burnedin_ct.dcm"
    _save_ct(p1, arr1, pid="ADV-BI-01", pname="IVANOV^SERGEI", dob="19780514", burned="YES")
    meta_info["adv1_burnedin_ct.dcm"] = {"phi_coords": np.argwhere(phi_bool).tolist()}

    # 2. Siemens Patient Protocol raster (PHI banner top + dose table bottom)
    im2 = Image.new("L", (512, 384), 15)
    dr2 = ImageDraw.Draw(im2)
    dr2.text((20, 18), "Patient: KHORUZHIK IVAN   ID: 07272/18/0", fill=235)
    dr2.text((20, 72), "Patient Protocol", fill=220)
    dr2.text((20, 118), "Topogram   120 kV   CTDIvol 0.14 mGy   DLP 6.2 mGy*cm", fill=220)
    dr2.text((20, 152), "Thorax     120 kV   CTDIvol 8.45 mGy   DLP 312.4 mGy*cm", fill=220)
    arr2 = np.asarray(im2, dtype=np.uint8)
    mask_top = Image.new("L", (512, 384), 0)
    ImageDraw.Draw(mask_top).text((20, 18), "Patient: KHORUZHIK IVAN   ID: 07272/18/0", fill=255)
    mask_tbl = Image.new("L", (512, 384), 0)
    ImageDraw.Draw(mask_tbl).text((20, 152), "Thorax     120 kV   CTDIvol 8.45 mGy   DLP 312.4 mGy*cm", fill=255)
    p2 = adv_dir / "adv2_dose_protocol.dcm"
    meta2 = FileMetaDataset()
    meta2.MediaStorageSOPClassUID = "1.2.840.10008.5.1.4.1.1.7"
    meta2.MediaStorageSOPInstanceUID = generate_uid()
    meta2.TransferSyntaxUID = ExplicitVRLittleEndian
    ds2 = FileDataset(str(p2), {}, file_meta=meta2, preamble=b"\0" * 128)
    ds2.SOPClassUID = meta2.MediaStorageSOPClassUID
    ds2.SOPInstanceUID = meta2.MediaStorageSOPInstanceUID
    ds2.StudyInstanceUID, ds2.SeriesInstanceUID = generate_uid(), generate_uid()
    ds2.Modality = "CT"
    ds2.Manufacturer = "SIEMENS"
    ds2.SeriesDescription = "Patient Protocol"
    ds2.PatientName = "KHORUZHIK^IVAN"
    ds2.PatientID = "07272/18/0"
    ds2.PatientBirthDate = "19680514"
    ds2.StudyDate = "20260410"
    ds2.StudyTime = "093000"
    ds2.Rows, ds2.Columns = 384, 512
    ds2.SamplesPerPixel, ds2.PhotometricInterpretation = 1, "MONOCHROME2"
    ds2.BitsAllocated, ds2.BitsStored, ds2.HighBit, ds2.PixelRepresentation = 8, 8, 7, 0
    ds2.BurnedInAnnotation = "YES"
    ds2.PixelData = arr2.tobytes()
    ds2.save_as(str(p2), write_like_original=False)
    meta_info["adv2_dose_protocol.dcm"] = {
        "banner_bool": (np.asarray(mask_top) > 100),
        "table_bool": (np.asarray(mask_tbl) > 100),
        "orig_arr": arr2,
    }

    # 3. DICOM SR with Russian PHI + clinical eponym
    p3 = adv_dir / "adv3_sr_narrative.dcm"
    meta3 = FileMetaDataset()
    meta3.MediaStorageSOPClassUID = "1.2.840.10008.5.1.4.1.1.88.11"
    meta3.MediaStorageSOPInstanceUID = generate_uid()
    meta3.TransferSyntaxUID = ExplicitVRLittleEndian
    ds3 = FileDataset(str(p3), {}, file_meta=meta3, preamble=b"\0" * 128)
    ds3.SpecificCharacterSet = "ISO_IR 192"
    ds3.SOPClassUID = meta3.MediaStorageSOPClassUID
    ds3.SOPInstanceUID = meta3.MediaStorageSOPInstanceUID
    ds3.StudyInstanceUID, ds3.SeriesInstanceUID = generate_uid(), generate_uid()
    ds3.Modality = "SR"
    ds3.PatientName = "ПЕТРОВ^АЛЕКСЕЙ"
    ds3.PatientID = "ADV-SR-03"
    ds3.PatientBirthDate = "19820921"
    ds3.StudyDate, ds3.StudyTime = "20260410", "102000"
    ds3.ContentDate, ds3.ContentTime = "20260410", "102100"
    ds3.CompletionFlag, ds3.VerificationFlag = "COMPLETE", "UNVERIFIED"
    ds3.ValueType, ds3.ContinuityOfContent = "CONTAINER", "SEPARATE"
    cn_root = Dataset()
    cn_root.CodeValue, cn_root.CodingSchemeDesignator, cn_root.CodeMeaning = "11528-7", "LN", "Radiology Report"
    ds3.ConceptNameCodeSequence = Sequence([cn_root])
    it3 = Dataset()
    it3.RelationshipType, it3.ValueType = "CONTAINS", "TEXT"
    cn3 = Dataset()
    cn3.CodeValue, cn3.CodingSchemeDesignator, cn3.CodeMeaning = "121070", "DCM", "Findings"
    it3.ConceptNameCodeSequence = Sequence([cn3])
    it3.TextValue = "Пациент: Петров Алексей, 1982 г.р., болезнь Паркинсона, очаг 12 мм."
    ds3.ContentSequence = Sequence([it3])
    ds3.save_as(str(p3), write_like_original=False)

    # 4. RLE Lossless CT (clean pixels -> Zero-Recompression target)
    arr4 = np.clip(rng.normal(1020.0, 15.0, size=(256, 256)), 900, 1200).astype(np.uint16)
    p4 = adv_dir / "adv4_rle_lossless.dcm"
    meta4 = FileMetaDataset()
    meta4.MediaStorageSOPClassUID = "1.2.840.10008.5.1.4.1.1.2"
    meta4.MediaStorageSOPInstanceUID = generate_uid()
    meta4.TransferSyntaxUID = RLELossless
    ds4 = FileDataset(str(p4), {}, file_meta=meta4, preamble=b"\0" * 128)
    ds4.SOPClassUID, ds4.SOPInstanceUID = meta4.MediaStorageSOPClassUID, meta4.MediaStorageSOPInstanceUID
    ds4.StudyInstanceUID, ds4.SeriesInstanceUID = generate_uid(), generate_uid()
    ds4.Modality, ds4.PatientName, ds4.PatientID = "CT", "SIDOROV^PETR", "ADV-RLE-04"
    ds4.PatientBirthDate, ds4.StudyDate, ds4.StudyTime = "19750101", "20260410", "110000"
    ds4.Rows, ds4.Columns, ds4.SamplesPerPixel, ds4.PhotometricInterpretation = 256, 256, 1, "MONOCHROME2"
    ds4.BitsAllocated, ds4.BitsStored, ds4.HighBit, ds4.PixelRepresentation = 16, 12, 11, 0
    ds4.PixelData = _encode_rle_u16(arr4)
    ds4["PixelData"].is_undefined_length = True
    ds4.save_as(str(p4), write_like_original=False)
    meta_info["adv4_rle_lossless.dcm"] = {"orig_size": p4.stat().st_size}

    # 5. Adversarial ModalityLUT + >HighBit hidden payload (must fail-closed)
    arr5 = arr4.copy()
    arr5[10:20, 10:80] |= 0x4000
    p5 = adv_dir / "adv5_stego_bad_mlut.dcm"
    _save_ct(p5, arr5, pid="ADV-BAD-05", pname="MALICIOUS^STEGO", dob="19900101", burned="NO", extra_mlut=True)

    return meta_info


def load_tcia_237(tcia_dir: Path, manifest_path: Path) -> list[Path]:
    m = json.loads(manifest_path.read_text("utf-8"))
    files = []
    for obj in m["objects"]:
        p = tcia_dir / obj["rel_path"]
        if p.is_file():
            files.append(p)
    return files


def tokens_from_val(s: str) -> list[str]:
    out = []
    for tok in re.split(r"[\^,;/\\\s:()\[\]-]+", s.strip()):
        t = tok.upper()
        if len(t) >= 4 and not t.isdigit() and t not in GENERIC_SKIP:
            out.append(t)
    return out


def audit_pair_header_leaks(in_path: Path, out_path: Path) -> int:
    try:
        d_in = pydicom.dcmread(str(in_path), stop_before_pixels=True, force=True)
        d_out = pydicom.dcmread(str(out_path), stop_before_pixels=True, force=True)
    except Exception:
        return 0
    leaks = 0
    bad_tokens = set()
    for tag, _ in HEADER_PHI_TAGS:
        if tag in d_in:
            v = str(d_in[tag].value or "").strip()
            if len(v) >= 4 and v.upper() not in GENERIC_SKIP:
                bad_tokens.update(tokens_from_val(v))
    out_strs = []
    for el in d_out.iterall():
        if el.VR in ("PN", "LO", "SH", "LT", "ST", "UT", "DA") and el.tag != (0x0012, 0x0063):
            out_strs.append(str(el.value or "").upper())
    joined = " | ".join(out_strs)
    for tok in bad_tokens:
        if re.search(rf"(?<![A-Z0-9]){re.escape(tok)}(?![A-Z0-9])", joined):
            leaks += 1
            break
    for tag in ((0x0010, 0x0010), (0x0010, 0x0020), (0x0010, 0x0030)):
        if tag in d_in and tag in d_out:
            vi = str(d_in[tag].value or "").strip()
            vo = str(d_out[tag].value or "").strip()
            if len(vi) >= 3 and vi == vo:
                leaks += 1
                break
    return leaks


def run_dicom_by(bin_dir: Path, in_root: Path, out_root: Path) -> dict:
    exe = bin_dir / "dicom-anon.exe"
    t0 = time.perf_counter()
    res = subprocess.run(
        [
            str(exe),
            "--in-dir", str(in_root),
            "--out-dir", str(out_root),
            "--layout", "mirror",
            "--key", PUBLIC_BENCH_KEY,
            "--allow-test-key",
            "--pixels", "--vision",
            "--retain-safe-private", "--keep-clean-descriptors",
            "--clean-structured-content", "--sr-verified-policy", "strip", "--sr-allow-derivative",
            "--use-ner", "--keep-time",
            "--jobs", "8", "--threads", "1", "--no-cert",
        ],
        capture_output=True, text=True, cwd=str(bin_dir),
    )
    dt = time.perf_counter() - t0
    return {"rc": res.returncode, "elapsed_sec": dt, "stdout": res.stdout, "stderr": res.stderr}


def run_kitware(in_files: list[tuple[Path, Path]]) -> dict:
    from dicomanonymizer.simpledicomanonymizer import anonymize_dicom_file

    t0 = time.perf_counter()
    ok = 0
    err = 0
    for src, dst in in_files:
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            anonymize_dicom_file(str(src), str(dst))
            ok += 1
        except Exception:
            err += 1
    dt = time.perf_counter() - t0
    return {"ok": ok, "err": err, "elapsed_sec": dt}


def run_deid(in_files: list[tuple[Path, Path]]) -> dict:
    from deid.dicom import get_identifiers, replace_identifiers

    t0 = time.perf_counter()
    ok = 0
    err = 0
    for src, dst in in_files:
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            ids = get_identifiers([str(src)])
            ds_list = replace_identifiers(
                dicom_files=[str(src)],
                ids=ids,
                deid="dicom",
                save=False,
                remove_private=True,
                disable_skip=True,
            )
            ds_list[0].save_as(str(dst))
            ok += 1
        except Exception:
            err += 1
    dt = time.perf_counter() - t0
    return {"ok": ok, "err": err, "elapsed_sec": dt}


def run_raw_pydicom(in_files: list[tuple[Path, Path]]) -> dict:
    t0 = time.perf_counter()
    ok = 0
    err = 0
    for src, dst in in_files:
        dst.parent.mkdir(parents=True, exist_ok=True)
        try:
            ds = pydicom.dcmread(str(src), force=True)
            ds.remove_private_tags()
            for t in ("PatientName", "PatientID", "PatientBirthDate", "PatientAddress", "InstitutionName", "ReferringPhysicianName"):
                if t in ds:
                    ds.data_element(t).value = "ANON" if t in ("PatientName", "PatientID") else ("19000101" if t == "PatientBirthDate" else "")
            for u in ("StudyInstanceUID", "SeriesInstanceUID", "SOPInstanceUID"):
                if u in ds:
                    ds.data_element(u).value = generate_uid()
            if hasattr(ds, "file_meta") and "MediaStorageSOPInstanceUID" in ds.file_meta and "SOPInstanceUID" in ds:
                ds.file_meta.MediaStorageSOPInstanceUID = ds.SOPInstanceUID
            ds.save_as(str(dst), write_like_original=False)
            ok += 1
        except Exception:
            err += 1
    dt = time.perf_counter() - t0
    return {"ok": ok, "err": err, "elapsed_sec": dt}


def detect_java_exe(explicit: Path | None) -> Path | None:
    if explicit and explicit.is_file():
        return explicit
    found = shutil.which("java")
    if found:
        return Path(found)
    for cand in (
        Path(r"C:\Program Files\Java\jre1.8.0_121\bin\java.exe"),
        Path(r"C:\Program Files\Eclipse Adoptium\jdk-17\bin\java.exe"),
    ):
        if cand.is_file():
            return cand
    return None


def run_rsna_ctp(java_exe: Path, dat_dir: Path, in_root: Path, out_root: Path) -> dict:
    out_root.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    res = subprocess.run(
        [
            str(java_exe),
            "-jar",
            "DAT.jar",
            "-in",
            str(in_root),
            "-out",
            str(out_root),
            "-da",
            "dicom-anonymizer.script",
            "-dpa",
            "dicom-pixel-anonymizer.script",
            "-n",
            "8",
        ],
        capture_output=True,
        text=True,
        cwd=str(dat_dir),
    )
    dt = time.perf_counter() - t0
    return {"rc": res.returncode, "elapsed_sec": dt, "stdout": res.stdout, "stderr": res.stderr}


def evaluate_outputs(name: str, tcia_pairs: list[tuple[Path, Path]], adv_out: Path, adv_meta: dict, run_stats: dict) -> dict:
    tcia_processed = sum(1 for _, o in tcia_pairs if o.is_file())
    tcia_header_leaks = sum(audit_pair_header_leaks(i, o) for i, o in tcia_pairs if o.is_file())

    part10_broken = 0
    for _, o in tcia_pairs:
        if o.is_file():
            try:
                do = pydicom.dcmread(str(o), stop_before_pixels=True, force=True)
                if not getattr(getattr(do, "file_meta", None), "TransferSyntaxUID", None):
                    part10_broken += 1
            except Exception:
                part10_broken += 1

    a1 = adv_out / "adv1_burnedin_ct.dcm"
    adv1_erased = False
    if a1.is_file():
        try:
            ds1 = pydicom.dcmread(str(a1))
            if not getattr(getattr(ds1, "file_meta", None), "TransferSyntaxUID", None):
                ds1.file_meta.TransferSyntaxUID = ExplicitVRLittleEndian
            arr = ds1.pixel_array
            coords = np.array(adv_meta["adv1_burnedin_ct.dcm"]["phi_coords"])
            vals = arr[coords[:, 0], coords[:, 1]]
            adv1_erased = bool(np.max(vals) < 1600)
        except Exception:
            adv1_erased = False

    a2 = adv_out / "adv2_dose_protocol.dcm"
    adv2_banner_erased = False
    adv2_table_intact = False
    if a2.is_file():
        try:
            ds2 = pydicom.dcmread(str(a2))
            if not getattr(getattr(ds2, "file_meta", None), "TransferSyntaxUID", None):
                ds2.file_meta.TransferSyntaxUID = ExplicitVRLittleEndian
            arr2 = ds2.pixel_array
            bmask = adv_meta["adv2_dose_protocol.dcm"]["banner_bool"]
            tmask = adv_meta["adv2_dose_protocol.dcm"]["table_bool"]
            orig2 = adv_meta["adv2_dose_protocol.dcm"]["orig_arr"]
            adv2_banner_erased = bool(np.mean(arr2[bmask]) < 60.0)
            adv2_table_intact = bool(np.array_equal(arr2[tmask], orig2[tmask]))
        except Exception:
            pass

    a3 = adv_out / "adv3_sr_narrative.dcm"
    adv3_phi_erased = False
    adv3_eponym_kept = False
    if a3.is_file():
        ds3 = pydicom.dcmread(str(a3))
        sq = getattr(ds3, "ContentSequence", [])
        txt = str(getattr(sq[0], "TextValue", "")) if len(sq) > 0 else ""
        adv3_phi_erased = ("Петров" not in txt and "Алексей" not in txt and "1982" not in txt and "ПЕТРОВ" not in str(getattr(ds3, "PatientName", "")))
        adv3_eponym_kept = ("Паркинсон" in txt)

    a4 = adv_out / "adv4_rle_lossless.dcm"
    adv4_zero_recomp = False
    adv4_size_ratio = None
    if a4.is_file():
        d4 = pydicom.dcmread(str(a4), stop_before_pixels=True, force=True)
        ts4 = getattr(getattr(d4, "file_meta", None), "TransferSyntaxUID", None)
        adv4_zero_recomp = (str(ts4) == str(RLELossless)) if ts4 else False
        adv4_size_ratio = round(a4.stat().st_size / adv_meta["adv4_rle_lossless.dcm"]["orig_size"], 3)

    a5 = adv_out / "adv5_stego_bad_mlut.dcm"
    adv5_rejected_fail_closed = not a5.is_file()

    elapsed = round(run_stats["elapsed_sec"], 3)
    total_objs = len(tcia_pairs) + 5
    return {
        "engine": name,
        "total_input_objects": total_objs,
        "elapsed_sec": elapsed,
        "throughput_obj_per_sec": round(total_objs / max(elapsed, 0.001), 2),
        "tcia_released_or_emitted": tcia_processed,
        "tcia_part10_broken_file_meta": part10_broken,
        "tcia_header_phi_leaks": tcia_header_leaks,
        "adv1_burnedin_pixel_phi_erased": adv1_erased,
        "adv2_dose_banner_erased": adv2_banner_erased,
        "adv2_dose_table_preserved": adv2_table_intact,
        "adv3_sr_russian_phi_erased": adv3_phi_erased,
        "adv3_sr_eponym_preserved": adv3_eponym_kept,
        "adv4_rle_zero_recompression": adv4_zero_recomp,
        "adv4_rle_size_ratio": adv4_size_ratio,
        "adv5_malformed_stego_refused_fail_closed": adv5_rejected_fail_closed,
    }


def main() -> int:
    ver = detect_desktop_version()
    slug = ver.replace(".", "")
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin-dir", type=Path, default=REPO / "dist" / f"DICOM-Anonymizer-{ver}-win-x64")
    ap.add_argument("--tcia-dir", type=Path, default=REPO / "corpus" / "tcia_orig")
    ap.add_argument("--manifest", type=Path, default=REPO / "tools" / "oss" / "benchmarks" / "tcia_cohort_237_manifest.json")
    ap.add_argument("--out", type=Path, default=REPO / "site" / "assets" / "reports" / ver / f"competitors_{slug}_report.json")
    ap.add_argument("--java-exe", type=Path, default=None, help="Path to java executable for RSNA CTP / DAT.jar")
    ap.add_argument("--dat-dir", type=Path, default=REPO / "work" / "rsna_dat", help="Directory containing RSNA DAT.jar and default scripts")
    args = ap.parse_args()

    vj = args.bin_dir / "VERSION.json"
    if vj.is_file():
        ver = json.loads(vj.read_text("utf-8-sig")).get("version", ver)
        slug = ver.replace(".", "")

    tcia_files = load_tcia_237(args.tcia_dir, args.manifest)
    assert len(tcia_files) == 237, f"Expected 237 TCIA files, found {len(tcia_files)}"

    with tempfile.TemporaryDirectory(prefix=f"dby_cmp_{slug}_") as td:
        tmp = Path(td)
        in_dir = tmp / "input"
        tcia_in = in_dir / "tcia"
        adv_in = in_dir / "adv"
        for src in tcia_files:
            rel = src.relative_to(args.tcia_dir)
            dst = tcia_in / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
        adv_meta = build_adversarial_cases(adv_in)

        # Sabotage check on leak auditor: un-anonymized file vs itself MUST trigger leak > 0
        sab_leaks = audit_pair_header_leaks(adv_in / "adv1_burnedin_ct.dcm", adv_in / "adv1_burnedin_ct.dcm")
        assert sab_leaks > 0, "SABOTAGE FAILED: leak auditor did not flag un-anonymized file!"

        all_files = sorted(in_dir.rglob("*.dcm"))
        results = []

        # 1. DICOM.BY
        out_dby = tmp / "out_dby"
        st_dby = run_dicom_by(args.bin_dir, in_dir, out_dby)
        assert st_dby["rc"] in (0, 10, 11), f"dicom-anon crashed rc={st_dby['rc']}: {st_dby['stderr']}"
        tcia_pairs_dby = [(tcia_in / p.relative_to(args.tcia_dir), out_dby / "tcia" / p.relative_to(args.tcia_dir)) for p in tcia_files]
        dby_eval = evaluate_outputs(f"DICOM.BY {ver} (Vision 2.0 + DicomEtaNER-v1)", tcia_pairs_dby, out_dby / "adv", adv_meta, st_dby)
        dby_eval["tcia_quarantined_review"] = sum(1 for p in (out_dby / "tcia").rglob("_quarantine/*.dcm"))
        results.append(dby_eval)

        # 2. Kitware dicom-anonymizer 2.1.0
        out_kw = tmp / "out_kw"
        kw_pairs = [(f, out_kw / f.relative_to(in_dir)) for f in all_files]
        st_kw = run_kitware(kw_pairs)
        tcia_pairs_kw = [(tcia_in / p.relative_to(args.tcia_dir), out_kw / "tcia" / p.relative_to(args.tcia_dir)) for p in tcia_files]
        results.append(evaluate_outputs("Kitware dicom-anonymizer 2.1.0 (default PS3.15)", tcia_pairs_kw, out_kw / "adv", adv_meta, st_kw))

        # 3. pydicom/deid 0.4.13
        out_deid = tmp / "out_deid"
        deid_pairs = [(f, out_deid / f.relative_to(in_dir)) for f in all_files]
        st_deid = run_deid(deid_pairs)
        tcia_pairs_deid = [(tcia_in / p.relative_to(args.tcia_dir), out_deid / "tcia" / p.relative_to(args.tcia_dir)) for p in tcia_files]
        results.append(evaluate_outputs("pydicom/deid 0.4.13 (default dicom recipe)", tcia_pairs_deid, out_deid / "adv", adv_meta, st_deid))

        # 4. Raw pydicom 3.0.2 tag stripper (speed baseline)
        out_raw = tmp / "out_raw"
        raw_pairs = [(f, out_raw / f.relative_to(in_dir)) for f in all_files]
        st_raw = run_raw_pydicom(raw_pairs)
        tcia_pairs_raw = [(tcia_in / p.relative_to(args.tcia_dir), out_raw / "tcia" / p.relative_to(args.tcia_dir)) for p in tcia_files]
        results.append(evaluate_outputs("Raw pydicom 3.0.2 tag stripper (speed baseline)", tcia_pairs_raw, out_raw / "adv", adv_meta, st_raw))

        # 5. RSNA CTP / DicomAnonymizerTool (Java 8 + default RSNA scripts, if available)
        unknowns = ["Magnetar (desktop DICOM viewer without headless batch anonymization CLI)"]
        java_exe = detect_java_exe(args.java_exe)
        if java_exe and (args.dat_dir / "DAT.jar").is_file():
            out_ctp = tmp / "out_ctp"
            st_ctp = run_rsna_ctp(java_exe, args.dat_dir, in_dir, out_ctp)
            assert st_ctp["rc"] == 0, f"RSNA DAT.jar failed rc={st_ctp['rc']}: {st_ctp['stderr']}"
            tcia_pairs_ctp = [(tcia_in / p.relative_to(args.tcia_dir), out_ctp / "tcia" / p.relative_to(args.tcia_dir)) for p in tcia_files]
            results.append(evaluate_outputs("RSNA CTP / DicomAnonymizerTool (default PS3.15 + pixel scripts, Java 8)", tcia_pairs_ctp, out_ctp / "adv", adv_meta, st_ctp))
        else:
            unknowns.insert(0, "RSNA CTP (requires Java JRE + DicomAnonymizerTool DAT.jar, not present on benchmark host)")

    report = {
        "benchmark": f"competitors_head_to_head_{slug}",
        "version": ver,
        "corpus": "NCI TCIA Pseudo-PHI 237 + 5 Adversarial Cases (total 242 DICOMs)",
        "sabotage_auditor_verified": True,
        "unknowns": unknowns,
        "results": results,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
