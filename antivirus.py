#!/usr/bin/env python3
import argparse
import concurrent.futures
import fnmatch
import hashlib
import json
import logging
import logging.handlers
import math
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import time
import urllib.request
import zipfile
from datetime import datetime

VERSION = "1.0.0"
IS_WIN = platform.system() == "Windows"
BASE_DIR = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))

DEFAULTS = {
    "signatures_file": "signatures.json",
    "signatures_url": "",
    "quarantine_dir": "quarantine",
    "cache_file": "scan_cache.json",
    "log_file": "killsis-av.log",
    "log_max_bytes": 2097152,
    "log_backups": 3,
    "workers": 4,
    "max_scan_mb": 64,
    "archive_depth": 3,
    "archive_max_files": 200,
    "auto_quarantine": True,
    "auto_delete": False,
    "kill_processes": False,
    "xor_key": 0x5A,
    "thresholds": {"suspicious": 40, "malicious": 80},
    "exclusions": [],
    "quick_paths": [],
    "full_paths": [],
    "guard_paths": [],
    "guard_interval": 5,
    "guard_debounce": 3,
    "guard_scan_existing": False,
    "autostart_name": "KillSiS Antivirus",
    "weights": {},
    "api_weights": {},
    "api_combos": [],
    "script_patterns": [],
    "suspicious_sections": [],
    "risky_path_parts": [],
    "doc_extensions": [],
    "exec_extensions": [],
    "macro_strings": [],
    "lnk_bad_strings": [],
    "suspicious_proc_names": [],
    "entropy_threshold": 7.2,
    "overlay_ratio": 0.35,
}

log = logging.getLogger("killsis-av")


def deep_merge(base, extra):
    out = dict(base)
    for k, v in extra.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path):
    cfg = json.loads(json.dumps(DEFAULTS))
    found = None
    if path:
        found = path
    else:
        for cand in (os.path.join(os.getcwd(), "config.json"), os.path.join(BASE_DIR, "config.json")):
            if os.path.isfile(cand):
                found = cand
                break
    if found:
        with open(found, "r", encoding="utf-8") as f:
            user = json.load(f)
        if not isinstance(user, dict):
            raise ValueError("config root must be a JSON object")
        cfg = deep_merge(cfg, user)
        cfg["_config_path"] = os.path.abspath(found)
    validate_config(cfg)
    return cfg


def validate_config(cfg):
    errs = []
    th = cfg.get("thresholds") or {}
    if not isinstance(th.get("suspicious"), (int, float)) or not isinstance(th.get("malicious"), (int, float)):
        errs.append("thresholds.suspicious and thresholds.malicious must be numbers")
    elif th["suspicious"] >= th["malicious"]:
        errs.append("thresholds.suspicious must be lower than thresholds.malicious")
    for key in ("workers", "max_scan_mb", "archive_depth", "guard_interval", "log_max_bytes"):
        if not isinstance(cfg.get(key), (int, float)) or cfg[key] <= 0:
            errs.append(key + " must be a positive number")
    if not isinstance(cfg.get("xor_key"), int) or not 1 <= cfg["xor_key"] <= 255:
        errs.append("xor_key must be an int between 1 and 255")
    for key in ("quick_paths", "full_paths", "guard_paths", "exclusions", "suspicious_sections",
                "risky_path_parts", "doc_extensions", "exec_extensions", "macro_strings",
                "lnk_bad_strings", "suspicious_proc_names"):
        if not isinstance(cfg.get(key), list) or not all(isinstance(x, str) for x in cfg[key]):
            errs.append(key + " must be a list of strings")
    for name, w in (cfg.get("weights") or {}).items():
        if not isinstance(w, (int, float)):
            errs.append("weights." + name + " must be a number")
    for name, w in (cfg.get("api_weights") or {}).items():
        if not isinstance(w, (int, float)):
            errs.append("api_weights." + name + " must be a number")
    for i, combo in enumerate(cfg.get("api_combos") or []):
        if not isinstance(combo, dict) or not combo.get("apis") or not isinstance(combo.get("weight"), (int, float)):
            errs.append("api_combos[%d] needs apis list and numeric weight" % i)
    for i, pat in enumerate(cfg.get("script_patterns") or []):
        if not isinstance(pat, dict) or not pat.get("pattern") or not isinstance(pat.get("weight"), (int, float)):
            errs.append("script_patterns[%d] needs pattern and numeric weight" % i)
            continue
        try:
            re.compile(pat["pattern"], re.I)
        except re.error as e:
            errs.append("script_patterns[%d] bad regex: %s" % (i, e))
    if errs:
        raise ValueError("bad config:\n  " + "\n  ".join(errs))


def expand(p):
    if not p:
        return p
    home = os.path.expanduser("~")
    repl = {
        "%USERPROFILE%": home,
        "%APPDATA%": os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming")),
        "%LOCALAPPDATA%": os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local")),
        "%TEMP%": os.environ.get("TEMP", os.environ.get("TMPDIR", "/tmp")),
        "%TMP%": os.environ.get("TMP", os.environ.get("TMPDIR", "/tmp")),
        "%PROGRAMDATA%": os.environ.get("PROGRAMDATA", "C:\\ProgramData"),
        "%SYSTEMROOT%": os.environ.get("SYSTEMROOT", "C:\\Windows"),
    }
    out = p
    for k, v in repl.items():
        out = re.sub(re.escape(k), lambda m: v, out, flags=re.I)
    return os.path.expandvars(os.path.expanduser(out))


def local_path(p):
    p = expand(p)
    if not os.path.isabs(p):
        p = os.path.join(BASE_DIR, p)
    return p


def setup_logging(cfg, console=True):
    log.setLevel(logging.INFO)
    log.handlers = []
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    try:
        fh = logging.handlers.RotatingFileHandler(
            local_path(cfg["log_file"]), maxBytes=int(cfg["log_max_bytes"]),
            backupCount=int(cfg["log_backups"]), encoding="utf-8")
        fh.setFormatter(fmt)
        log.addHandler(fh)
    except OSError:
        pass
    if console and sys.stderr is not None:
        sh = logging.StreamHandler()
        sh.setFormatter(logging.Formatter("%(message)s"))
        log.addHandler(sh)


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def sha256_of(data):
    return hashlib.sha256(data).hexdigest()


def pattern_to_regex(hexpat):
    parts = []
    toks = hexpat.replace(" ", "").lower()
    if len(toks) % 2:
        raise ValueError("odd length pattern: " + hexpat)
    for i in range(0, len(toks), 2):
        t = toks[i:i + 2]
        if t == "??":
            parts.append(b".")
        else:
            parts.append(re.escape(bytes([int(t, 16)])))
    return re.compile(b"".join(parts), re.S)


class Signatures:
    def __init__(self, path):
        self.path = path
        self.hashes = {}
        self.patterns = []
        self.load()

    def load(self):
        if not os.path.isfile(self.path):
            log.warning("signature file not found: %s", self.path)
            return
        with open(self.path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        self.hashes = {k.lower(): v for k, v in (raw.get("hashes") or {}).items()}
        self.patterns = []
        for entry in raw.get("patterns") or []:
            try:
                self.patterns.append((entry.get("name", "pattern"), pattern_to_regex(entry["hex"])))
            except (KeyError, ValueError) as e:
                log.warning("skipping bad signature pattern: %s", e)

    def match_hash(self, digest):
        return self.hashes.get(digest.lower())

    def match_patterns(self, data):
        return [name for name, rx in self.patterns if rx.search(data)]


def parse_pe(data):
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    try:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return None
        coff = pe_off + 4
        nsec = struct.unpack_from("<H", data, coff + 2)[0]
        opt_size = struct.unpack_from("<H", data, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", data, opt)[0] if opt + 2 <= len(data) else 0
        is64 = magic == 0x20B
        sections = []
        sec_off = opt + opt_size
        for i in range(min(nsec, 96)):
            o = sec_off + i * 40
            if o + 40 > len(data):
                break
            name = data[o:o + 8].split(b"\x00")[0].decode("ascii", "replace")
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, o + 8)
            chars = struct.unpack_from("<I", data, o + 36)[0]
            sections.append({"name": name, "vsize": vsize, "vaddr": vaddr,
                             "raw_size": raw_size, "raw_ptr": raw_ptr, "chars": chars})
        imports = []
        dd_base = opt + (112 if is64 else 96)
        if dd_base + 16 <= len(data):
            imp_rva, imp_size = struct.unpack_from("<II", data, dd_base + 8)
            imports = read_imports(data, sections, imp_rva, is64)
        end = 0
        for s in sections:
            end = max(end, s["raw_ptr"] + s["raw_size"])
        return {"sections": sections, "imports": imports, "is64": is64,
                "overlay": max(0, len(data) - end) if end else 0}
    except (struct.error, IndexError, OverflowError):
        return None


def rva_to_off(sections, rva):
    for s in sections:
        span = max(s["vsize"], s["raw_size"])
        if s["vaddr"] <= rva < s["vaddr"] + span:
            return s["raw_ptr"] + (rva - s["vaddr"])
    return rva if rva < 0x1000 else None


def cstr(data, off, limit=256):
    if off is None or off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, off + limit)
    if end < 0:
        end = min(len(data), off + limit)
    return data[off:end].decode("ascii", "replace")


def read_imports(data, sections, imp_rva, is64):
    out = []
    if not imp_rva:
        return out
    off = rva_to_off(sections, imp_rva)
    if off is None:
        return out
    thunk_size = 8 if is64 else 4
    ord_bit = (1 << 63) if is64 else (1 << 31)
    for i in range(256):
        o = off + i * 20
        if o + 20 > len(data):
            break
        oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, o)
        if not oft and not name_rva and not ft:
            break
        dll = cstr(data, rva_to_off(sections, name_rva))
        thunk_off = rva_to_off(sections, oft or ft)
        funcs = []
        if thunk_off is not None:
            for j in range(2048):
                to = thunk_off + j * thunk_size
                if to + thunk_size > len(data):
                    break
                val = struct.unpack_from("<Q" if is64 else "<I", data, to)[0]
                if val == 0:
                    break
                if val & ord_bit:
                    continue
                name_off = rva_to_off(sections, val & 0x7FFFFFFF)
                fn = cstr(data, name_off + 2) if name_off is not None else ""
                if fn:
                    funcs.append(fn)
        out.append({"dll": dll, "functions": funcs})
    return out


def ext_of(name):
    return os.path.splitext(name.lower())[1]


def analyze(name, path_str, data, cfg, sigs, depth=0):
    w = cfg["weights"]
    score = 0
    reasons = []

    def hit(key, reason, points=None):
        nonlocal score
        pts = w.get(key, 0) if points is None else points
        if pts:
            score += pts
            reasons.append("%s (+%s)" % (reason, pts))

    digest = sha256_of(data)
    sig_name = sigs.match_hash(digest)
    if sig_name:
        return 1000, ["signature hash match: " + str(sig_name)], digest
    for pname in sigs.match_patterns(data):
        return 1000, ["signature pattern match: " + pname], digest

    ext = ext_of(name)
    lower_path = path_str.replace("/", "\\").lower()
    parts = name.lower().split(".")
    if len(parts) >= 3 and "." + parts[-2] in cfg["doc_extensions"] and ext in cfg["exec_extensions"]:
        hit("double_extension", "double extension disguise")
    is_pe = data[:2] == b"MZ"
    if is_pe and ext in cfg["doc_extensions"]:
        hit("masquerade", "executable content with document extension")
    if ext in (".exe", ".dll", ".scr") and data[:4] in (b"%PDF", b"PK\x03\x04", b"\xd0\xcf\x11\xe0"):
        hit("masquerade", "document/archive content with executable extension")
    if ext in cfg["exec_extensions"]:
        for part in cfg["risky_path_parts"]:
            if part.lower() in lower_path:
                hit("risky_path", "executable in risky location: " + part)
                break

    pe = parse_pe(data) if is_pe else None
    if pe:
        all_funcs = []
        for imp in pe["imports"]:
            all_funcs.extend(imp["functions"])
        func_set = set(all_funcs)
        for fn in sorted(func_set):
            if fn in cfg["api_weights"]:
                hit("api", "imports " + fn, cfg["api_weights"][fn])
        for combo in cfg["api_combos"]:
            if all(a in func_set for a in combo["apis"]):
                hit("api_combo", combo.get("label", "dangerous API combination"), combo["weight"])
        for s in pe["sections"]:
            if s["name"].lower() in [x.lower() for x in cfg["suspicious_sections"]]:
                hit("suspicious_section", "suspicious section name " + s["name"])
            if s["chars"] & 0x80000000 and s["chars"] & 0x20000000:
                hit("rwx_section", "writable+executable section " + s["name"])
            if s["raw_size"] > 1024:
                blob = data[s["raw_ptr"]:s["raw_ptr"] + s["raw_size"]]
                if entropy(blob) >= cfg["entropy_threshold"]:
                    hit("high_entropy_section", "high entropy section " + s["name"])
        if len(data) > 4096 and pe["overlay"] / max(1, len(data)) >= cfg["overlay_ratio"]:
            hit("overlay", "large overlay appended to PE")
        if not pe["imports"] and len(data) > 8192:
            hit("no_imports", "PE with no import table")

    if ext in (".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".hta", ".scr", ".txt") or not pe:
        text = data[:1048576].decode("utf-8", "ignore")
        if ext in (".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".hta") or "powershell" in text.lower():
            for pat in cfg["script_patterns"]:
                if re.search(pat["pattern"], text, re.I):
                    hit("script", pat.get("label", "suspicious script pattern"), pat["weight"])
            blobs = re.findall(r"[A-Za-z0-9+/=]{300,}", text)
            if blobs:
                hit("base64_blob", "long base64 blob in script")

    if data[:4] == b"\xd0\xcf\x11\xe0":
        low = data.lower()
        for ms in cfg["macro_strings"]:
            if ms.lower().encode() in low:
                hit("macro", "Office macro marker: " + ms)
                break

    if ext == ".lnk" and data[:4] == b"\x4c\x00\x00\x00":
        strings = " ".join(re.findall(rb"[\x20-\x7e]{4,}", data)).decode("ascii", "ignore").lower()
        wide = data.decode("utf-16-le", "ignore").lower()
        for bad in cfg["lnk_bad_strings"]:
            if bad.lower() in strings or bad.lower() in wide:
                hit("lnk_target", "shortcut references " + bad)

    if ext in (".zip", ".jar", ".apk") or data[:4] == b"PK\x03\x04":
        if depth < cfg["archive_depth"]:
            sub_score, sub_reasons = scan_archive(data, cfg, sigs, depth)
            if sub_score:
                score += sub_score
                reasons.extend(sub_reasons)

    return score, reasons, digest


def scan_archive(data, cfg, sigs, depth):
    import io
    total = 0
    reasons = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return 0, []
    limit = int(cfg["max_scan_mb"]) * 1024 * 1024
    for info in zf.infolist()[:int(cfg["archive_max_files"])]:
        if info.is_dir() or info.file_size > limit:
            continue
        try:
            blob = zf.read(info.filename)
        except (RuntimeError, zipfile.BadZipFile, OSError):
            continue
        s, r, _ = analyze(os.path.basename(info.filename), info.filename, blob, cfg, sigs, depth + 1)
        if s >= cfg["thresholds"]["suspicious"]:
            total = max(total, s)
            reasons.append("archive member %s: %s" % (info.filename, "; ".join(r[:3])))
    return total, reasons


def verdict_for(score, cfg):
    if score >= cfg["thresholds"]["malicious"]:
        return "malicious"
    if score >= cfg["thresholds"]["suspicious"]:
        return "suspicious"
    return "clean"


class Cache:
    def __init__(self, path):
        self.path = path
        self.data = {}
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    self.data = json.load(f)
            except (OSError, ValueError):
                self.data = {}

    def get(self, path, mtime, size):
        ent = self.data.get(os.path.abspath(path))
        if ent and ent.get("mtime") == mtime and ent.get("size") == size:
            return ent
        return None

    def put(self, path, mtime, size, result):
        self.data[os.path.abspath(path)] = {
            "mtime": mtime, "size": size, "sha256": result["sha256"],
            "score": result["score"], "verdict": result["verdict"], "reasons": result["reasons"],
        }

    def save(self):
        try:
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump(self.data, f)
        except OSError as e:
            log.warning("could not write cache: %s", e)


def scan_file(path, cfg, sigs, cache=None):
    st = os.stat(path)
    if cache:
        hit_ent = cache.get(path, st.st_mtime, st.st_size)
        if hit_ent:
            return {"path": path, "sha256": hit_ent["sha256"], "score": hit_ent["score"],
                    "verdict": hit_ent["verdict"], "reasons": hit_ent["reasons"], "cached": True}
    limit = int(cfg["max_scan_mb"]) * 1024 * 1024
    with open(path, "rb") as f:
        data = f.read(limit)
    score, reasons, digest = analyze(os.path.basename(path), path, data, cfg, sigs)
    if IS_WIN:
        try:
            with open(path + ":Zone.Identifier", "r", encoding="utf-8", errors="ignore") as f:
                if "ZoneId=3" in f.read():
                    pts = cfg["weights"].get("downloaded_mark", 0)
                    if pts and ext_of(path) in cfg["exec_extensions"]:
                        score += pts
                        reasons.append("downloaded from internet mark (+%s)" % pts)
        except OSError:
            pass
    result = {"path": path, "sha256": digest, "score": score,
              "verdict": verdict_for(score, cfg), "reasons": reasons, "cached": False}
    if cache:
        cache.put(path, st.st_mtime, st.st_size, result)
    return result


def excluded(path, cfg):
    ap = os.path.abspath(path)
    for pat in cfg["exclusions"]:
        pat = expand(pat)
        if fnmatch.fnmatch(ap, pat) or fnmatch.fnmatch(os.path.basename(path), pat) or ap.startswith(os.path.abspath(pat)):
            return True
    return False


def collect_files(paths, cfg):
    out = []
    for p in paths:
        p = expand(p)
        if os.path.isfile(p):
            if not excluded(p, cfg):
                out.append(p)
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if not excluded(os.path.join(root, d), cfg)]
                for fn in files:
                    fp = os.path.join(root, fn)
                    if not excluded(fp, cfg):
                        out.append(fp)
        else:
            log.warning("path not found, skipping: %s", p)
    return out


class Quarantine:
    def __init__(self, cfg):
        self.cfg = cfg
        self.dir = local_path(cfg["quarantine_dir"])
        self.index_path = os.path.join(self.dir, "index.json")
        os.makedirs(self.dir, exist_ok=True)
        self.entries = []
        if os.path.isfile(self.index_path):
            try:
                with open(self.index_path, "r", encoding="utf-8") as f:
                    self.entries = json.load(f)
            except (OSError, ValueError):
                self.entries = []

    def save_index(self):
        with open(self.index_path, "w", encoding="utf-8") as f:
            json.dump(self.entries, f, indent=2)

    def add(self, result):
        src = result["path"]
        qid = hashlib.sha256((src + str(time.time())).encode()).hexdigest()[:16]
        stored = os.path.join(self.dir, qid + ".quar")
        key = self.cfg["xor_key"]
        with open(src, "rb") as f, open(stored, "wb") as out:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                out.write(bytes(b ^ key for b in chunk))
        os.remove(src)
        entry = {"id": qid, "original": os.path.abspath(src), "stored": stored,
                 "sha256": result["sha256"], "score": result["score"],
                 "verdict": result["verdict"], "reasons": result["reasons"],
                 "time": datetime.now().isoformat(timespec="seconds")}
        self.entries.append(entry)
        self.save_index()
        log.warning("quarantined %s -> %s", src, qid)
        return entry

    def find(self, qid):
        for e in self.entries:
            if e["id"] == qid or e["id"].startswith(qid):
                return e
        return None

    def restore(self, qid, dest=None):
        entry = self.find(qid)
        if not entry:
            raise ValueError("no quarantine entry " + qid)
        target = dest or entry["original"]
        os.makedirs(os.path.dirname(os.path.abspath(target)), exist_ok=True)
        key = self.cfg["xor_key"]
        with open(entry["stored"], "rb") as f, open(target, "wb") as out:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                out.write(bytes(b ^ key for b in chunk))
        os.remove(entry["stored"])
        self.entries.remove(entry)
        self.save_index()
        return target

    def delete(self, qid):
        entry = self.find(qid)
        if not entry:
            raise ValueError("no quarantine entry " + qid)
        if os.path.isfile(entry["stored"]):
            os.remove(entry["stored"])
        self.entries.remove(entry)
        self.save_index()
        return entry["original"]


def run_scan(paths, cfg, sigs, as_json=False, quarantine=None):
    files = collect_files(paths, cfg)
    cache = Cache(local_path(cfg["cache_file"]))
    results = []
    errors = 0
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=int(cfg["workers"])) as pool:
        futs = {pool.submit(scan_file, fp, cfg, sigs, cache): fp for fp in files}
        for fut in concurrent.futures.as_completed(futs):
            done += 1
            try:
                results.append(fut.result())
            except OSError as e:
                errors += 1
                log.warning("could not scan %s: %s", futs[fut], e)
            if not as_json and done % 200 == 0:
                print("scanned %d/%d" % (done, len(files)))
    cache.save()
    threats = [r for r in results if r["verdict"] != "clean"]
    threats.sort(key=lambda r: -r["score"])
    if quarantine is not None:
        for r in threats:
            if r["verdict"] == "malicious" and os.path.isfile(r["path"]):
                if cfg["auto_delete"]:
                    os.remove(r["path"])
                    r["action"] = "deleted"
                else:
                    quarantine.add(r)
                    r["action"] = "quarantined"
    report = {"scanned": len(results), "errors": errors,
              "threats": threats, "clean": len(results) - len(threats)}
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        for r in threats:
            print("[%s] score=%s %s" % (r["verdict"].upper(), r["score"], r["path"]))
            for reason in r["reasons"]:
                print("    " + reason)
            if r.get("action"):
                print("    action: " + r["action"])
        print("done: %d scanned, %d clean, %d flagged, %d errors" %
              (report["scanned"], report["clean"], len(threats), errors))
    log.info("scan finished: %s", {k: report[k] for k in ("scanned", "clean", "errors")})
    return report


def snapshot(paths, cfg):
    seen = {}
    for fp in collect_files(paths, cfg):
        try:
            st = os.stat(fp)
            seen[fp] = (st.st_mtime, st.st_size)
        except OSError:
            pass
    return seen


def guard_command(cfg, sigs):
    lock_path = os.path.join(BASE_DIR, "guard.lock")
    if os.path.isfile(lock_path):
        try:
            with open(lock_path) as f:
                old_pid = int(f.read().strip() or 0)
            os.kill(old_pid, 0)
            log.error("guard already running (pid %d)", old_pid)
            return 2
        except (OSError, ValueError):
            pass
    with open(lock_path, "w") as f:
        f.write(str(os.getpid()))
    quar = Quarantine(cfg)
    paths = cfg["guard_paths"]
    log.info("guard started, watching %d locations", len(paths))
    known = snapshot(paths, cfg)
    if cfg["guard_scan_existing"]:
        run_scan(paths, cfg, sigs, quarantine=quar if cfg["auto_quarantine"] else None)
        known = snapshot(paths, cfg)
    pending = {}
    try:
        while True:
            time.sleep(float(cfg["guard_interval"]))
            now = snapshot(paths, cfg)
            for fp, sig in now.items():
                if known.get(fp) != sig and fp not in pending:
                    pending[fp] = (time.time(), sig)
            for fp in list(pending):
                since, sig = pending[fp]
                if fp not in now:
                    del pending[fp]
                    continue
                if now[fp] != sig:
                    pending[fp] = (time.time(), now[fp])
                    continue
                if time.time() - since >= float(cfg["guard_debounce"]):
                    del pending[fp]
                    try:
                        r = scan_file(fp, cfg, sigs)
                    except OSError as e:
                        log.warning("guard could not scan %s: %s", fp, e)
                        continue
                    if r["verdict"] == "malicious" and cfg["auto_quarantine"]:
                        quar.add(r)
                    elif r["verdict"] != "clean":
                        log.warning("guard flagged %s score=%s %s", fp, r["score"], r["reasons"])
                    else:
                        log.info("guard clean: %s", fp)
            known = now
    except KeyboardInterrupt:
        log.info("guard stopped")
    finally:
        try:
            os.remove(lock_path)
        except OSError:
            pass
    return 0


def list_processes():
    procs = []
    if IS_WIN:
        try:
            out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True,
                                 text=True, timeout=30).stdout
        except (OSError, subprocess.TimeoutExpired):
            return procs
        for line in out.splitlines():
            m = re.match(r'"([^"]+)","(\d+)"', line)
            if m:
                procs.append({"name": m.group(1), "pid": int(m.group(2)), "path": ""})
        try:
            ps = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Get-CimInstance Win32_Process | ForEach-Object { \"$($_.ProcessId)|$($_.ExecutablePath)\" }"],
                capture_output=True, text=True, timeout=60).stdout
            paths = {}
            for line in ps.splitlines():
                if "|" in line:
                    pid, _, p = line.partition("|")
                    if pid.strip().isdigit():
                        paths[int(pid.strip())] = p.strip()
            for pr in procs:
                pr["path"] = paths.get(pr["pid"], "")
        except (OSError, subprocess.TimeoutExpired):
            pass
    else:
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                exe = os.readlink("/proc/%s/exe" % pid)
            except OSError:
                exe = ""
            try:
                with open("/proc/%s/comm" % pid) as f:
                    name = f.read().strip()
            except OSError:
                name = ""
            procs.append({"name": name, "pid": int(pid), "path": exe})
    return procs


def flag_process(pr, cfg):
    reasons = []
    low = (pr["path"] or "").replace("/", "\\").lower()
    if pr["name"].lower() in [n.lower() for n in cfg["suspicious_proc_names"]]:
        reasons.append("suspicious process name")
    for part in cfg["risky_path_parts"]:
        if part.lower() in low and ext_of(pr["path"]) in cfg["exec_extensions"]:
            reasons.append("running from risky location: " + part)
            break
    if low.endswith((".ps1", ".vbs", ".js", ".bat", ".cmd", ".hta")):
        reasons.append("script process")
    return reasons


def scan_procs(cfg):
    flagged = []
    for pr in list_processes():
        reasons = flag_process(pr, cfg)
        if reasons:
            flagged.append((pr, reasons))
            print("[FLAGGED] pid=%d %s %s" % (pr["pid"], pr["name"], pr["path"]))
            for r in reasons:
                print("    " + r)
            if cfg["kill_processes"] and pr["pid"] != os.getpid():
                try:
                    os.kill(pr["pid"], 9)
                    print("    killed (kill_processes enabled in config)")
                except OSError as e:
                    print("    kill failed: %s" % e)
    print("processes checked, %d flagged" % len(flagged))
    return 1 if flagged else 0


def audit_entry(label, value, cfg):
    low = value.replace("/", "\\").lower()
    flags = []
    for part in cfg["risky_path_parts"]:
        if part.lower() in low:
            flags.append("points into " + part)
            break
    for token in ("powershell", "wscript", "cscript", "mshta", "-enc", "http://", "https://"):
        if token in low:
            flags.append("contains " + token)
    mark = "FLAGGED" if flags else "ok"
    print("[%s] %s -> %s" % (mark, label, value))
    for f in flags:
        print("    " + f)
    return bool(flags)


def audit(cfg):
    flagged = 0
    if IS_WIN:
        import winreg
        for hive, hname in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
            for sub in ("Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                        "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"):
                try:
                    key = winreg.OpenKey(hive, sub)
                except OSError:
                    continue
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    flagged += audit_entry(hname + "\\" + sub.split("\\")[-1] + "\\" + name, str(value), cfg)
                    i += 1
                winreg.CloseKey(key)
        for folder in (expand("%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
                       expand("%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup")):
            if os.path.isdir(folder):
                for fn in os.listdir(folder):
                    flagged += audit_entry("Startup\\" + fn, os.path.join(folder, fn), cfg)
        try:
            out = subprocess.run(["schtasks", "/query", "/fo", "LIST", "/v"],
                                 capture_output=True, text=True, timeout=60).stdout
            task = ""
            for line in out.splitlines():
                if line.startswith("TaskName:"):
                    task = line.split(":", 1)[1].strip()
                elif line.startswith("Task To Run:"):
                    flagged += audit_entry("Task " + task, line.split(":", 1)[1].strip(), cfg)
        except (OSError, subprocess.TimeoutExpired):
            print("could not query scheduled tasks")
    else:
        folder = os.path.expanduser("~/.config/autostart")
        if os.path.isdir(folder):
            for fn in os.listdir(folder):
                try:
                    with open(os.path.join(folder, fn), encoding="utf-8", errors="ignore") as f:
                        for line in f:
                            if line.startswith("Exec="):
                                flagged += audit_entry("autostart/" + fn, line[5:].strip(), cfg)
                except OSError:
                    pass
        print("note: full persistence audit is Windows-only, checked autostart folder")
    print("audit done, %d flagged entries" % flagged)
    return 1 if flagged else 0


def guard_launch_command(cfg):
    cfg_path = cfg.get("_config_path", os.path.join(BASE_DIR, "config.json"))
    if getattr(sys, "frozen", False):
        guard_exe = os.path.join(BASE_DIR, "killsis-guard.exe")
        if os.path.isfile(guard_exe):
            return '"%s" guard --config "%s"' % (guard_exe, cfg_path)
        return '"%s" guard --config "%s"' % (sys.executable, cfg_path)
    return '"%s" "%s" guard --config "%s"' % (sys.executable, os.path.abspath(__file__), cfg_path)


def install_autostart(cfg):
    cmd = guard_launch_command(cfg)
    if IS_WIN:
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                 "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, winreg.KEY_SET_VALUE)
            winreg.SetValueEx(key, cfg["autostart_name"], 0, winreg.REG_SZ, cmd)
            winreg.CloseKey(key)
            print("autostart installed (registry Run): " + cmd)
            return 0
        except OSError as e:
            print("registry failed (%s), trying Startup folder" % e)
        folder = expand("%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup")
        os.makedirs(folder, exist_ok=True)
        bat = os.path.join(folder, "killsis-antivirus-guard.bat")
        with open(bat, "w", encoding="utf-8") as f:
            f.write("@echo off\r\nstart \"\" /min " + cmd + "\r\n")
        print("autostart installed (Startup folder): " + bat)
        return 0
    print("autostart install is Windows-only. On Linux use a systemd user service running:")
    print("  " + cmd)
    return 2


def uninstall_autostart(cfg):
    removed = False
    if IS_WIN:
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                 "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, winreg.KEY_SET_VALUE)
            winreg.DeleteValue(key, cfg["autostart_name"])
            winreg.CloseKey(key)
            removed = True
        except OSError:
            pass
        bat = os.path.join(expand("%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
                           "killsis-antivirus-guard.bat")
        if os.path.isfile(bat):
            os.remove(bat)
            removed = True
    print("autostart removed" if removed else "no autostart entry found")
    return 0 if removed else 1


def update_signatures(cfg):
    url = cfg.get("signatures_url") or ""
    if not url:
        print("no signatures_url set in config, nothing to fetch")
        return 2
    print("fetching " + url)
    with urllib.request.urlopen(url, timeout=30) as resp:
        raw = resp.read(16 * 1024 * 1024)
    data = json.loads(raw.decode("utf-8"))
    hashes = data.get("hashes")
    patterns = data.get("patterns")
    if not isinstance(hashes, dict) or not isinstance(patterns, list):
        print("downloaded file is not a valid signature database")
        return 2
    for digest in hashes:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            print("invalid hash in download: " + digest)
            return 2
    for entry in patterns:
        pattern_to_regex(entry["hex"])
    dest = local_path(cfg["signatures_file"])
    if os.path.isfile(dest):
        shutil.copyfile(dest, dest + ".bak")
    with open(dest, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    print("signatures updated: %d hashes, %d patterns" % (len(hashes), len(patterns)))
    return 0


def status(cfg, sigs):
    quar = Quarantine(cfg)
    cache = Cache(local_path(cfg["cache_file"]))
    print("killsis-antivirus " + VERSION)
    print("platform: " + platform.system())
    print("config: " + cfg.get("_config_path", "(built-in defaults)"))
    print("signatures: %d hashes, %d patterns" % (len(sigs.hashes), len(sigs.patterns)))
    print("thresholds: suspicious>=%s malicious>=%s" %
          (cfg["thresholds"]["suspicious"], cfg["thresholds"]["malicious"]))
    print("quarantine: %d items in %s" % (len(quar.entries), quar.dir))
    print("cache: %d entries" % len(cache.data))
    print("auto_quarantine: %s  auto_delete: %s  kill_processes: %s" %
          (cfg["auto_quarantine"], cfg["auto_delete"], cfg["kill_processes"]))
    lock_path = os.path.join(BASE_DIR, "guard.lock")
    if os.path.isfile(lock_path):
        print("guard: lock file present (pid %s)" % open(lock_path).read().strip())
    else:
        print("guard: not running")
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="killsis-antivirus",
                                description="KillSiS Antivirus - signature + heuristic scanner with real-time guard")
    p.add_argument("--config", help="path to config.json")
    p.add_argument("--version", action="version", version="killsis-antivirus " + VERSION)
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("scan", help="scan files or folders")
    s.add_argument("paths", nargs="+")
    s.add_argument("--json", action="store_true")
    s.add_argument("--no-quarantine", action="store_true")
    for name, helptext in (("quick", "scan quick_paths from config"), ("full", "scan full_paths from config")):
        q = sub.add_parser(name, help=helptext)
        q.add_argument("--json", action="store_true")
        q.add_argument("--no-quarantine", action="store_true")
    sub.add_parser("guard", help="run real-time protection in background")
    sub.add_parser("scan-procs", help="check running processes")
    sub.add_parser("audit", help="check persistence locations")
    sub.add_parser("update", help="download signature database from config URL")
    sub.add_parser("status", help="show engine status")
    sub.add_parser("install-autostart", help="start guard at Windows logon")
    sub.add_parser("uninstall-autostart", help="remove guard autostart")
    q = sub.add_parser("quarantine", help="manage quarantined files")
    qsub = q.add_subparsers(dest="qcmd")
    qsub.add_parser("list")
    r = qsub.add_parser("restore")
    r.add_argument("id")
    r.add_argument("--to")
    d = qsub.add_parser("delete")
    d.add_argument("id")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except (OSError, ValueError) as e:
        print("config error: %s" % e, file=sys.stderr)
        return 2
    setup_logging(cfg, console=args.cmd != "guard")
    sigs = Signatures(local_path(cfg["signatures_file"]))
    try:
        if args.cmd is None:
            if getattr(sys, "frozen", False):
                return guard_command(cfg, sigs)
            parser.print_help()
            return 0
        if args.cmd in ("scan", "quick", "full"):
            paths = args.paths if args.cmd == "scan" else cfg[args.cmd + "_paths"]
            if not paths:
                print("no %s_paths configured" % args.cmd, file=sys.stderr)
                return 2
            quar = None
            if cfg["auto_quarantine"] and not args.no_quarantine:
                quar = Quarantine(cfg)
            report = run_scan(paths, cfg, sigs, as_json=args.json, quarantine=quar)
            return 1 if report["threats"] else 0
        if args.cmd == "guard":
            return guard_command(cfg, sigs)
        if args.cmd == "scan-procs":
            return scan_procs(cfg)
        if args.cmd == "audit":
            return audit(cfg)
        if args.cmd == "update":
            return update_signatures(cfg)
        if args.cmd == "status":
            return status(cfg, sigs)
        if args.cmd == "install-autostart":
            return install_autostart(cfg)
        if args.cmd == "uninstall-autostart":
            return uninstall_autostart(cfg)
        if args.cmd == "quarantine":
            quar = Quarantine(cfg)
            if args.qcmd == "list" or args.qcmd is None:
                for e in quar.entries:
                    print("%s  %s  score=%s  %s" % (e["id"], e["time"], e["score"], e["original"]))
                print("%d items" % len(quar.entries))
                return 0
            if args.qcmd == "restore":
                print("restored to " + quar.restore(args.id, args.to))
                return 0
            if args.qcmd == "delete":
                print("deleted quarantine copy of " + quar.delete(args.id))
                return 0
    except (OSError, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
