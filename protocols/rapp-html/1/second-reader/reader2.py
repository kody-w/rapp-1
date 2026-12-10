#!/usr/bin/env python3
"""Independent, offline rapp-html/1 reader. See REPORT.md for spec limitations."""

import base64
import binascii
from contextlib import ExitStack
from dataclasses import dataclass
from decimal import Decimal, ROUND_FLOOR, localcontext
import hashlib
import json
import math
import os
from pathlib import Path
import re
import struct
import sys
import unicodedata
import zlib


class Refusal(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Refusal(message)


HEX = re.compile(r"[0-9a-f]{64}\Z")
# Section 6.1 was not supplied; these provisional grammars are disclosed.
LABEL = re.compile(r"[a-z][a-z0-9-]*\Z")
RAPPID = re.compile(r"rappid:@([a-z][a-z0-9-]*)/([a-z][a-z0-9-]*):[0-9a-f]{64}\Z")
MEDIA = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+/[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
KNOWN = frozenset(("egg", "agent", "skill", "card", "legacy"))
MANIFEST_TAG = '<script type="application/json" id="rapp-html-manifest">'
FILE_TAG = '<script type="application/octet-stream" id="rapp-html-file-{}-{}">'


def number_text(value):
    """Shortest round-tripping decimal, then ECMA-262's decimal placement."""
    require(math.isfinite(value), "non-finite JSON number")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    value = abs(value)
    with localcontext() as ctx:
        ctx.prec = 1100
        exact = Decimal.from_float(value)
        exponent = exact.adjusted()
        for digits in range(1, 18):
            step = Decimal(10) ** (exponent - digits + 1)
            lower = int((exact / step).to_integral_value(rounding=ROUND_FLOOR))
            candidates = [
                (abs(Decimal(n) * step - exact), n % 2, Decimal(n) * step)
                for n in (lower, lower + 1)
                if float(Decimal(n) * step) == value
            ]
            if candidates:
                shortest = min(candidates)[2].normalize()
                break
        else:
            raise Refusal("cannot serialize binary64 number")
        _, coefficient, power = shortest.as_tuple()
        text = "".join(str(n) for n in coefficient)
        point = len(text) + power
        if 0 < point <= 21:
            result = text[:point] + ("." + text[point:] if point < len(text)
                                     else "0" * (point - len(text)))
        elif -6 < point <= 0:
            result = "0." + "0" * (-point) + text
        else:
            result = text[0] + ("." + text[1:] if len(text) > 1 else "")
            result += "e" + ("+" if point - 1 >= 0 else "") + str(point - 1)
    return sign + result


@dataclass(frozen=True)
class Number:
    text: str


def parsed_number(token):
    value = float(token)
    serialized = number_text(value)
    if value == 0:
        coefficient = re.split("[eE]", token, maxsplit=1)[0].lstrip("-").replace(".", "")
        require(not coefficient.strip("0"), "number loses mathematical value")
        return Number(serialized)
    require(Decimal(token) == Decimal(serialized), "number loses mathematical value")
    return Number(serialized)


def string_domain(text):
    require(not any(0xD800 <= ord(c) <= 0xDFFF or 0xFDD0 <= ord(c) <= 0xFDEF
                    or ord(c) & 0xFFFF in (0xFFFE, 0xFFFF) for c in text),
            "surrogate or Unicode noncharacter")


def canonical(value):
    def encode(item, depth):
        if isinstance(item, str):
            string_domain(item)
            return json.dumps(item, ensure_ascii=False, separators=(",", ":"))
        if item is None:
            return "null"
        if isinstance(item, bool):
            return "true" if item else "false"
        if isinstance(item, Number):
            return item.text
        if isinstance(item, (int, float)):
            return parsed_number(str(item)).text
        require(isinstance(item, (dict, list)), "not a JSON value")
        require(depth <= 64, "JSON nesting exceeds 64")
        if isinstance(item, list):
            return "[" + ",".join(encode(v, depth + 1) for v in item) + "]"
        for key in item:
            require(isinstance(key, str), "non-string object key")
            string_domain(key)
        keys = sorted(item, key=lambda key: key.encode("utf-16-be"))
        return "{" + ",".join(encode(k, depth + 1) + ":" + encode(item[k], depth + 1)
                              for k in keys) + "}"

    encoded = encode(value, 1).encode("utf-8")
    require(len(encoded) <= 1024 * 1024, "canonical JSON exceeds 1 MiB")
    return encoded


def load_json(data, exact=False):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON member")
            result[key] = value
        return result

    def constant(_):
        raise Refusal("non-JSON numeric constant")

    require(not data.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM is forbidden")
    try:
        text = data.decode("utf-8")
        value = json.loads(text, object_pairs_hook=pairs, parse_int=parsed_number,
                           parse_float=parsed_number, parse_constant=constant)
        encoded = canonical(value)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Refusal("invalid JSON: " + str(exc)) from exc
    require(not exact or encoded == data, "JSON is not exactly canonical")
    return value


def members(value, keys, label):
    require(isinstance(value, dict) and set(value) == set(keys.split()),
            label + " has wrong members")


def human_string(value, label):
    require(isinstance(value, str), label + " must be a string")
    require("<" not in value and unicodedata.normalize("NFC", value) == value,
            label + " must be NFC and contain no '<'")


def valid_path(path, html=True):
    require(isinstance(path, str) and path and path != "manifest.json",
            "invalid carried path")
    require(unicodedata.normalize("NFC", path) == path, "path must be NFC")
    require(not html or "<" not in path, "HTML path contains '<'")
    require("\\" not in path, "backslash in path")
    for segment in path.split("/"):
        require(segment not in ("", ".", "..") and not segment.endswith((".", " ")),
                "unsafe path segment")
        require(":" not in segment and not any(ord(c) < 32 for c in segment),
                "control or colon in path")
        basename = segment.split(".")[0]
        # ASCII case folding only, as specified by section 9.1.
        upper = basename.translate(str.maketrans("abcdefghijklmnopqrstuvwxyz",
                                                "ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
        require(upper not in {"CON", "PRN", "AUX", "NUL"}
                and re.fullmatch(r"(COM|LPT)[1-9]", upper) is None,
                "reserved path segment")


def hash_bytes(data):
    return hashlib.sha256(b"rapp/1:egg\n" + data).hexdigest()


def checked_hash(value):
    require(isinstance(value, str) and HEX.fullmatch(value), "invalid fingerprint")


def ordered_paths(records, fields, html=True):
    require(isinstance(records, list), "file list must be an array")
    paths = []
    for record in records:
        members(record, fields, "file record")
        valid_path(record["path"], html=html)
        checked_hash(record["hash"])
        paths.append(record["path"])
    require(paths == sorted(set(paths), key=lambda path: path.encode("utf-8")),
            "paths must be unique and UTF-8 sorted")
    return paths


def element(text, tag):
    require(text.count(tag) == 1, "expected exactly one element: " + tag)
    start = text.index(tag) + len(tag)
    end = text.find("</script>", start)
    require(end >= 0, "unterminated carried element")
    return text[start:end]


def stored_zip(data):
    """Check both ZIP header sets, without accepting zipfile's repair heuristics."""
    require(len(data) >= 22, "truncated ZIP")
    end = struct.unpack_from("<4s4H2IH", data, len(data) - 22)
    magic, disk, cd_disk, count_disk, count, cd_size, cd_offset, comment = end
    require(magic == b"PK\x05\x06" and disk == cd_disk == comment == 0
            and count_disk == count and cd_offset + cd_size == len(data) - 22,
            "non-deterministic ZIP end record")
    local = []
    cursor = 0
    while cursor < cd_offset:
        require(cursor + 30 <= cd_offset, "truncated ZIP local header")
        fields = struct.unpack_from("<4s5H3I2H", data, cursor)
        magic, version, flags, method, time, date, crc, size, raw_size, nlen, extra = fields
        require(magic == b"PK\x03\x04" and flags == 0x0800 and method == time == extra == 0
                and date == 0x0021 and size == raw_size,
                "non-deterministic ZIP local header")
        start = cursor + 30
        stop = start + nlen + size
        require(stop <= cd_offset, "ZIP data overlaps central directory")
        name = data[start:start + nlen]
        try:
            decoded = name.decode("utf-8")
        except UnicodeError as exc:
            raise Refusal("invalid ZIP filename UTF-8") from exc
        octets = data[start + nlen:stop]
        require(zlib.crc32(octets) == crc, "ZIP CRC mismatch")
        local.append((decoded, octets, cursor, fields[1:9], name))
        cursor = stop
    require(cursor == cd_offset and len(local) == count, "ZIP local entry count mismatch")
    for decoded, octets, offset, common, name in local:
        require(cursor + 46 <= len(data) - 22, "truncated ZIP central header")
        fields = struct.unpack_from("<4s6H3I5H2I", data, cursor)
        (magic, made_by, version, flags, method, time, date, crc, size, raw_size,
         nlen, extra, comment, disk, internal, external, local_offset) = fields
        require(magic == b"PK\x01\x02" and fields[2:10] == common
                and extra == comment == disk == 0 and local_offset == offset
                and nlen == len(name), "ZIP central/local headers disagree")
        require(data[cursor + 46:cursor + 46 + nlen] == name, "ZIP names disagree")
        cursor += 46 + nlen
    require(cursor == len(data) - 22, "ZIP gaps or trailing records")
    require(len({entry[0] for entry in local}) == len(local), "duplicate ZIP filename")
    return [(entry[0], entry[1]) for entry in local]


def egg(data, depth=1):
    require(depth <= 64, "sub-egg nesting exceeds reader safety limit")
    is_zip = data.startswith(b"PK")
    entries = stored_zip(data) if is_zip else []
    if is_zip:
        require(entries and entries[0][0] == "manifest.json", "egg manifest must be first")
    manifest = load_json(entries[0][1] if is_zip else data, exact=True)
    members(manifest, "schema variant rappid created_utc contents payload sig", "egg manifest")
    require(manifest["schema"] == "rapp/1-egg", "wrong egg schema")
    identity = manifest["rappid"]
    require(isinstance(identity, str) and RAPPID.fullmatch(identity),
            "rappid fails provisional lexical check (missing section 6.1)")
    utc = manifest["created_utc"]
    require(isinstance(utc, str) and re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", utc),
        "UTC fails provisional lexical check (missing section 7.4)")
    require(isinstance(manifest["payload"], dict), "egg payload must be an object")
    paths = ordered_paths(manifest["contents"], "path hash", html=False)
    variant = manifest["variant"]
    require(isinstance(variant, str) and variant in {
        "organism", "rapplication", "session", "invite", "neighborhood", "estate", "sealed"
    }, "unknown egg variant")
    require(is_zip == (variant not in ("session", "invite")), "wrong egg container")
    files = dict(entries[1:])
    require([name for name, _ in entries] == (["manifest.json"] + paths if is_zip else [])
            and (is_zip or not paths), "egg entry set/order mismatch")
    for record in manifest["contents"]:
        require(hash_bytes(files[record["path"]]) == record["hash"], "egg file hash mismatch")
    sig = manifest["sig"]
    require(sig is None or isinstance(sig, str), "egg signature must be a string or null")
    require(sig is None, "cannot verify signed egg: sections 10 and 13 were not supplied")
    require(variant not in ("invite", "sealed"), "egg variant requires a verified signature")
    payload = manifest["payload"]
    if variant in ("organism", "rapplication"):
        required = {"rappid.json", "soul.md" if variant == "organism" else "agent.py"}
        require(required <= files.keys(), "egg missing variant-required root files")
        packed_identity = load_json(files["rappid.json"])
        require(isinstance(packed_identity, dict)
                and packed_identity.get("rappid") == identity
                and packed_identity.get("schema", "rapp/1") == "rapp/1",
                "egg identity mismatch")
    elif variant == "session":
        members(payload, "runtime transcript", "session payload")
        require(isinstance(payload["runtime"], str) and isinstance(payload["transcript"], list)
                and all(isinstance(item, dict) for item in payload["transcript"]),
                "invalid session payload")
    elif variant in ("neighborhood", "estate"):
        key = "members" if variant == "neighborhood" else "neighborhoods"
        members(payload, key, "collection payload")
        identities = payload[key]
        require(isinstance(identities, list) and all(isinstance(i, str) for i in identities),
                "invalid collection identity list")
        require(len(set(identities)) == len(identities), "duplicate collection identity")
        expected = {}
        for item in identities:
            match = RAPPID.fullmatch(item)
            require(match is not None, "invalid collection rappid")
            filename = match[1] + "--" + match[2] + ".egg"
            require(filename not in expected, "collection filenames collide")
            expected[filename] = item
        require(set(files) == set(expected), "collection entries do not match identities")
        for name, octets in files.items():
            nested, _ = egg(octets, depth + 1)
            require(nested["rappid"] == expected[name], "sub-egg identity mismatch")
            if variant == "estate":
                require(nested["variant"] == "neighborhood", "estate needs neighborhood eggs")
            else:
                require(nested["variant"] == "organism", "neighborhood needs organism eggs")
    unsigned = {key: value for key, value in manifest.items() if key != "sig"}
    address = hashlib.sha256(b"rapp/1:egg-manifest\n" + canonical(unsigned)).hexdigest()
    return manifest, address


def verify(data):
    try:
        text = data.decode("utf-8")
    except UnicodeError as exc:
        raise Refusal("container is not UTF-8") from exc
    manifest = load_json(element(text, MANIFEST_TAG).encode("utf-8"), exact=True)
    members(manifest, "schema title parts", "HTML manifest")
    require(manifest["schema"] == "rapp-html/1", "wrong HTML manifest schema")
    human_string(manifest["title"], "title")
    parts = manifest["parts"]
    require(isinstance(parts, list) and parts, "parts must be a nonempty array")
    # Validate the entire manifest before touching any carried bytes.
    for part in parts:
        members(part, "kind name files", "part")
        require(isinstance(part["kind"], str) and LABEL.fullmatch(part["kind"]),
                "kind fails provisional lclabel check (missing section 6.1)")
        human_string(part["name"], "part name")
        ordered_paths(part["files"], "path hash media_type encoding")
        require(part["files"], "files must be nonempty")
        for record in part["files"]:
            require(record["encoding"] == "base64", "unsupported encoding")
            require(isinstance(record["media_type"], str) and MEDIA.fullmatch(record["media_type"]),
                    "media_type must be type/subtype")
    report = {"schema": "rapp-html/1", "title": manifest["title"], "parts": []}
    carried = []
    for i, part in enumerate(parts):
        kind = part["kind"]
        skipped = kind not in KNOWN
        result = {"kind": kind, "name": part["name"], "files": [], "skipped": skipped}
        decoded = {}
        for j, record in enumerate(part["files"]):
            if skipped:
                continue
            encoded = element(text, FILE_TAG.format(i, j))
            try:
                octets = base64.b64decode(encoded, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise Refusal("invalid padded base64") from exc
            require(base64.b64encode(octets).decode("ascii") == encoded,
                    "base64 is not in canonical padded form")
            fingerprint = hash_bytes(octets)
            require(fingerprint == record["hash"], "carried file hash mismatch: " + record["path"])
            decoded[record["path"]] = octets
            result["files"].append({"path": record["path"], "hash": fingerprint})
        if not skipped:
            paths = list(decoded)
            if kind == "egg":
                require(len(paths) == 1, "egg part must have exactly one file")
                _, result["egg_address"] = egg(decoded[paths[0]])
            elif kind == "agent":
                require(len(paths) == 1 and "/" not in paths[0] and paths[0].endswith(".py"),
                        "agent must be one root .py file")
            elif kind == "skill":
                require("SKILL.md" in decoded, "skill needs root SKILL.md")
            elif kind == "card":
                require(len(paths) == 1 and paths[0].endswith(".agentcard"),
                        "card must be one .agentcard file")
                card = load_json(decoded[paths[0]])
                require(isinstance(card, dict) and card.get("schema") == "rapp-agent-card/1",
                        "invalid agent card schema")
            carried.extend((i, path, octets) for path, octets in decoded.items())
        report["parts"].append(result)
    return report, carried


def unpack(data, destination):
    report, carried = verify(data)
    # Separate part directories preserve same-named files in different parts.
    for i, path, _ in carried:
        valid_path(path)
    with ExitStack() as stack:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

        def opened(path, parent=None):
            fd = os.open(path, flags, dir_fd=parent)
            stack.callback(os.close, fd)
            return fd

        absolute = Path(os.path.abspath(destination))
        require(absolute != Path("/"), "destination must be a new directory")
        parent = opened("/")
        for segment in absolute.parts[1:-1]:
            parent = opened(segment, parent)
        os.mkdir(absolute.name, mode=0o700, dir_fd=parent)
        root = opened(absolute.name, parent)
        directories = {(): root}
        for i, path, octets in carried:
            segments = (f"part-{i:04d}", *path.split("/"))
            for n in range(1, len(segments)):
                prefix = segments[:n]
                if prefix not in directories:
                    parent = directories[prefix[:-1]]
                    os.mkdir(prefix[-1], mode=0o700, dir_fd=parent)
                    directories[prefix] = opened(prefix[-1], parent)
            fd = os.open(segments[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directories[segments[:-1]])
            with os.fdopen(fd, "wb") as stream:
                stream.write(octets)
    return report


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        require(len(args) in (2, 3) and args[0] in ("verify", "unpack")
                and len(args) == (2 if args[0] == "verify" else 3),
                "usage: reader2.py verify FILE | unpack FILE NEW_DIRECTORY")
        data = Path(args[1]).read_bytes()
        report = verify(data)[0] if args[0] == "verify" else unpack(data, args[2])
    except (Refusal, OSError) as exc:
        print("REFUSED: " + str(exc).replace("\n", " ").replace("\r", " "))
        return 1
    print(json.dumps(report, ensure_ascii=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
