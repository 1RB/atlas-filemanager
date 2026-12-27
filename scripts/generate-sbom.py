#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 JSON SBOM from legal/dependency-inventory.json.

Uses only the Python 3 standard library (zero third-party dependencies).
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import sys
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

TOOL_NAME = "atlas-generate-sbom"
TOOL_VERSION = "1.0.0"
CYCLONEDX_SCHEMA = "http://cyclonedx.org/schema/bom-1.5.schema.json"

OPTIONAL_INVENTORY_SCOPES = frozenset({
    "development-or-optional",
    "windows-build",
    "web-build",
    "separately-installed-optional-driver",
    "optional-cloud-tool",
})

WEB_ECOSYSTEMS = frozenset({"website", "website-edge"})
WEB_SCOPE_PREFIXES = ("web-", "website-", "edge-site-")

_SPDX_TOKEN_RE = re.compile(
    r"\s*(?:(\()|(\))|(AND|OR|WITH)(?=\s|\(|$)|([A-Za-z0-9][A-Za-z0-9.-]*\+?))"
)
_SPDX_KEYWORDS = frozenset({"AND", "OR", "WITH"})


def is_valid_spdx_expression(expr: str) -> bool:
    """Return True if *expr* conforms to SPDX 2.x license expression syntax."""
    text = expr.strip()
    if not text:
        return False

    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        match = _SPDX_TOKEN_RE.match(text, pos)
        if not match or match.end() == pos:
            return False
        pos = match.end()
        if match.group(1):
            tokens.append(("LPAREN", "("))
        elif match.group(2):
            tokens.append(("RPAREN", ")"))
        elif match.group(3):
            tokens.append((match.group(3), match.group(3)))
        elif match.group(4):
            ident = match.group(4)
            if ident in _SPDX_KEYWORDS:
                return False
            # Reject bare '+' or trailing double '+' or pure numbers
            if ident.endswith("++") or ident.isdigit():
                return False
            tokens.append(("ID", ident))
        else:
            return False

    if not tokens:
        return False

    idx = 0

    def parse_or() -> bool:
        nonlocal idx
        if not parse_and():
            return False
        while idx < len(tokens) and tokens[idx][0] == "OR":
            idx += 1
            if not parse_and():
                return False
        return True

    def parse_and() -> bool:
        nonlocal idx
        if not parse_primary():
            return False
        while idx < len(tokens) and tokens[idx][0] == "AND":
            idx += 1
            if not parse_primary():
                return False
        return True

    def parse_primary() -> bool:
        nonlocal idx
        if idx >= len(tokens):
            return False
        kind, _ = tokens[idx]
        if kind == "LPAREN":
            idx += 1
            if not parse_or():
                return False
            if idx >= len(tokens) or tokens[idx][0] != "RPAREN":
                return False
            idx += 1
            return True
        if kind == "ID":
            idx += 1
            if idx < len(tokens) and tokens[idx][0] == "WITH":
                idx += 1
                if idx >= len(tokens) or tokens[idx][0] != "ID":
                    return False
                # Exception IDs cannot carry a '+' suffix in SPDX syntax.
                if tokens[idx][1].endswith("+"):
                    return False
                idx += 1
            return True
        return False

    return parse_or() and idx == len(tokens)


def build_purl(ecosystem: str, name: str, version: str) -> str:
    """Build a Package URL (purl) for a dependency inventory entry."""
    eco = (ecosystem or "").strip().lower()
    encoded_ver = urllib.parse.quote(version, safe="-._~")

    if eco == "cargo":
        encoded_name = urllib.parse.quote(name, safe="-._~")
        return f"pkg:cargo/{encoded_name}@{encoded_ver}"

    if eco in ("npm", "website", "website-edge"):
        if name.startswith("@") and "/" in name:
            namespace, pkg_name = name.split("/", 1)
            encoded_ns = urllib.parse.quote(namespace, safe="-._~")
            encoded_pkg = urllib.parse.quote(pkg_name, safe="-._~")
            return f"pkg:npm/{encoded_ns}/{encoded_pkg}@{encoded_ver}"
        encoded_name = urllib.parse.quote(name, safe="-._~")
        return f"pkg:npm/{encoded_name}@{encoded_ver}"

    encoded_name = urllib.parse.quote(name, safe="-._~")
    return f"pkg:generic/{encoded_name}@{encoded_ver}"


def build_licenses(declared_license: str | None) -> list[dict[str, Any]]:
    """Format a declared license as a CycloneDX 1.5 licenses array."""
    if not declared_license or not str(declared_license).strip():
        return [{"license": {"name": "NOASSERTION"}}]
    cleaned = str(declared_license).strip()
    if is_valid_spdx_expression(cleaned):
        return [{"expression": cleaned}]
    return [{"license": {"name": cleaned}}]


def map_component_scope(inventory_scope: str) -> str:
    """Map an Atlas inventory scope to CycloneDX component scope."""
    if inventory_scope in OPTIONAL_INVENTORY_SCOPES:
        return "optional"
    return "required"


def should_include_entry(entry: dict[str, Any], scope: str) -> bool:
    """Return True if *entry* should be included for the requested SBOM *scope*."""
    if scope == "all":
        return True
    entry_scope = str(entry.get("scope", ""))
    ecosystem = str(entry.get("ecosystem", "")).lower()
    if entry_scope.startswith(WEB_SCOPE_PREFIXES):
        return False
    if ecosystem in WEB_ECOSYSTEMS:
        return False
    return True


def _external_references(source: str | None) -> list[dict[str, str]]:
    if not source:
        return []
    url = str(source).strip()
    if not (url.startswith("https://") or url.startswith("http://")):
        return []
    ref_type = (
        "vcs"
        if any(host in url.lower() for host in ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org"))
        else "distribution"
    )
    return [{"type": ref_type, "url": url}]


def generate_sbom(
    inventory: dict[str, Any],
    version: str,
    scope: str = "desktop",
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Convert an Atlas dependency-inventory dict into a CycloneDX 1.5 BOM dict."""
    if scope not in ("desktop", "all"):
        raise ValueError(f"Unsupported scope: {scope!r} (expected 'desktop' or 'all')")
    if not version or not version.strip():
        raise ValueError("Version must be a non-empty string")
    version = version.strip()

    ts = timestamp or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cargo_lock_sha = str(inventory.get("cargoLockSha256", ""))
    seed = f"https://atlasnative.com/sbom/{version}/{scope}/{cargo_lock_sha}"
    serial_number = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, seed)}"

    root_ref = f"atlas-file-manager@{version}"
    metadata_properties: list[dict[str, str]] = [
        {"name": "atlas:scope", "value": scope},
    ]
    if inventory.get("target"):
        metadata_properties.append({"name": "atlas:target", "value": str(inventory["target"])})
    if cargo_lock_sha:
        metadata_properties.append({"name": "atlas:cargoLockSha256", "value": cargo_lock_sha})

    components: list[dict[str, Any]] = []
    seen_refs: dict[str, int] = {}

    for entry in inventory.get("packages", []):
        if not should_include_entry(entry, scope):
            continue

        ecosystem = str(entry.get("ecosystem", "generic"))
        entry_scope = str(entry.get("scope", "unknown"))
        name = str(entry["name"])
        pkg_version = str(entry["version"])

        base_ref = f"{ecosystem}:{name}@{pkg_version}"
        count = seen_refs.get(base_ref, 0) + 1
        seen_refs[base_ref] = count
        bom_ref = base_ref if count == 1 else f"{base_ref}#{count}"

        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": bom_ref,
            "name": name,
            "version": pkg_version,
            "scope": map_component_scope(entry_scope),
            "purl": build_purl(ecosystem, name, pkg_version),
            "licenses": build_licenses(entry.get("declaredLicense")),
            "properties": [
                {"name": "atlas:ecosystem", "value": ecosystem},
                {"name": "atlas:scope", "value": entry_scope},
            ],
        }
        ext_refs = _external_references(entry.get("source"))
        if ext_refs:
            component["externalReferences"] = ext_refs
        components.append(component)

    bom: dict[str, Any] = {
        "$schema": CYCLONEDX_SCHEMA,
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "author": "Atlas Contributors",
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": "Atlas File Manager",
                "version": version,
                "purl": build_purl("generic", "atlas-file-manager", version),
                "licenses": [{"expression": "AGPL-3.0-or-later"}],
                "supplier": {
                    "name": "Atlas Contributors",
                    "url": ["https://atlasnative.com"],
                },
            },
            "properties": metadata_properties,
        },
        "components": components,
        "dependencies": [
            {
                "ref": root_ref,
                "dependsOn": [comp["bom-ref"] for comp in components],
            }
        ],
    }
    return bom


def deterministic_components_sha256(bom: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 over the BOM's components list."""
    canonical = json.dumps(bom.get("components", []), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def resolve_inventory_path(inventory_arg: str) -> Path:
    """Resolve the inventory path from CWD or relative to repository root."""
    candidate = Path(inventory_arg)
    if candidate.is_file():
        return candidate
    repo_root = Path(__file__).resolve().parents[1]
    fallback = repo_root / inventory_arg
    if fallback.is_file():
        return fallback
    raise FileNotFoundError(f"Dependency inventory not found: {inventory_arg}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate a CycloneDX 1.5 JSON SBOM from Atlas dependency-inventory.json."
    )
    parser.add_argument(
        "--version",
        required=True,
        help="Atlas File Manager release version (e.g. 0.4.0).",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Destination path for the CycloneDX 1.5 JSON file.",
    )
    parser.add_argument(
        "--scope",
        choices=("desktop", "all"),
        default="desktop",
        help="Component scope: 'desktop' excludes web-* dependencies; 'all' includes everything.",
    )
    parser.add_argument(
        "--inventory",
        default="legal/dependency-inventory.json",
        help="Path to legal/dependency-inventory.json.",
    )
    parser.add_argument(
        "--timestamp",
        default=None,
        help="Optional UTC ISO-8601 timestamp (YYYY-MM-DDTHH:MM:SSZ) for reproducible builds.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    inventory_path = resolve_inventory_path(args.inventory)
    with inventory_path.open("r", encoding="utf-8") as fh:
        inventory = json.load(fh)

    bom = generate_sbom(
        inventory=inventory,
        version=args.version,
        scope=args.scope,
        timestamp=args.timestamp,
    )

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(bom, indent=2, ensure_ascii=False) + "\n"
    output_path.write_text(rendered, encoding="utf-8", newline="\n")

    file_sha256 = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    components_sha256 = deterministic_components_sha256(bom)
    print(
        f"Generated CycloneDX 1.5 SBOM: {output_path} "
        f"({len(bom['components'])} components, scope={args.scope}, "
        f"components_sha256={components_sha256}, sha256={file_sha256})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
