#!/usr/bin/env python3
"""Compare explicit security declarations in two decoded Android releases."""

import argparse
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

from review_android import ANDROID

APP_ATTRIBUTES = (
    "debuggable", "testOnly", "usesCleartextTraffic", "networkSecurityConfig",
    "allowBackup", "fullBackupContent", "dataExtractionRules", "permission",
)
COMPONENTS = {"activity", "activity-alias", "service", "receiver", "provider"}
COMPONENT_ATTRIBUTES = (
    "exported", "enabled", "permission", "readPermission", "writePermission",
    "grantUriPermissions", "authorities", "targetActivity",
)


def read_xml(path, expected):
    with path.open("rb") as source:
        data = source.read(5_000_001)
    if len(data) > 5_000_000:
        raise ValueError("XML exceeds the 5 MB input limit.")
    text = data.decode("utf-8-sig")
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ValueError("DTD/entity declarations are unsupported.")
    if "${" in text:
        raise ValueError("Unresolved placeholders require resolved XML.")
    root = ET.fromstring(text)
    if root.tag != expected:
        raise ValueError("Expected root element " + expected)
    booleans = {
        ANDROID + name for name in (
            "exported", "enabled", "debuggable", "testOnly", "allowBackup",
            "usesCleartextTraffic", "grantUriPermissions",
        )
    } | {"cleartextTrafficPermitted", "includeSubdomains", "overridePins"}
    for element in root.iter():
        for key, value in element.attrib.items():
            if key in booleans and value not in {"true", "false"}:
                raise ValueError("Boolean values must be resolved to true or false.")
    return root


def canonical(element):
    """Ignore XML formatting and ordering while preserving duplicate children."""
    children = [canonical(child) for child in element]
    return {
        "tag": element.tag,
        "attributes": dict(sorted(element.attrib.items())),
        "text": (element.text or "").strip(),
        "children": sorted(children, key=lambda child: json.dumps(child, sort_keys=True)),
    }


def attributes(element, names):
    return {name: element.get(ANDROID + name) for name in names}


def snapshot(manifest, network):
    root = read_xml(manifest, "manifest")
    package = root.get("package")
    if not package:
        raise ValueError("Merged manifest must declare its package.")
    app = root.find("application")
    if app is None:
        raise ValueError("Missing application element.")
    if app.get(ANDROID + "networkSecurityConfig") and network is None:
        raise ValueError("Supply the resolved network configuration for this release.")
    components = {}
    for element in app:
        if element.tag not in COMPONENTS:
            continue
        name = element.get(ANDROID + "name")
        if not name:
            raise ValueError("Component is missing android:name.")
        if name.startswith("."):
            name = package + name
        elif "." not in name:
            name = package + "." + name
        key = element.tag + ":" + name
        if key in components:
            raise ValueError("Duplicate component identity.")
        components[key] = {
            **attributes(element, COMPONENT_ATTRIBUTES),
            "declarations": sorted(
                [canonical(child) for child in element],
                key=lambda child: json.dumps(child, sort_keys=True),
            ),
        }
    permissions = [
        canonical(element) for element in root
        if element.tag in {"uses-permission", "uses-permission-sdk-23", "permission"}
    ]
    return {
        "package": package,
        "application": attributes(app, APP_ATTRIBUTES),
        "sdk": canonical(root.find("uses-sdk")) if root.find("uses-sdk") is not None else None,
        "permissions": sorted(permissions, key=lambda item: json.dumps(item, sort_keys=True)),
        "components": components,
        "network": canonical(read_xml(network, "network-security-config")) if network else None,
    }


def compare(before, after):
    changes = []
    for category in ("application", "components"):
        for key in sorted(before[category].keys() | after[category].keys()):
            old, new = before[category].get(key), after[category].get(key)
            if old != new:
                changes.append({"category": category, "key": key, "before": old, "after": new})
    for category in ("permissions", "sdk", "network"):
        if before[category] != after[category]:
            changes.append({"category": category, "before": before[category], "after": after[category]})
    return changes


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before-manifest", required=True, type=Path)
    parser.add_argument("--after-manifest", required=True, type=Path)
    parser.add_argument("--before-network-config", type=Path)
    parser.add_argument("--after-network-config", type=Path)
    args = parser.parse_args(argv)
    inputs = {
        "before": {"manifest": str(args.before_manifest),
                   "network_config": str(args.before_network_config) if args.before_network_config else None},
        "after": {"manifest": str(args.after_manifest),
                  "network_config": str(args.after_network_config) if args.after_network_config else None},
    }
    releases = {}
    errors = []
    for side, manifest, network in (
        ("before", args.before_manifest, args.before_network_config),
        ("after", args.after_manifest, args.after_network_config),
    ):
        try:
            releases[side] = snapshot(manifest, network)
        except (OSError, UnicodeError, ET.ParseError, ValueError, RecursionError) as error:
            errors.append({"side": side, "message": str(error)})
    if not errors and releases["before"]["package"] != releases["after"]["package"]:
        errors.append({"side": "comparison", "message": "Release package names differ."})
    changes = compare(releases["before"], releases["after"]) if not errors else []
    report = {
        "schema_version": "1.0",
        "completion": "incomplete" if errors else "completed-limited-checks",
        "inputs": inputs,
        "changes": changes,
        "errors": errors,
        "limitations": [
            "Explicit declarations in supplied XML only. Missing attributes appear as null.",
            "Network files are caller-selected. Resource linkage and effective policy require review.",
            "Platform defaults, manifest merging, runtime behavior, and vulnerability severity require separate assessment.",
        ],
    }
    print(json.dumps(report, indent=2))
    if errors:
        return 2
    return 1 if changes else 0


if __name__ == "__main__":
    sys.exit(main())
