#!/usr/bin/env python3
"""Authorization-gated, offline Nmap planning and reporting.

This tool selects only from a small allowlist of low-impact Nmap inventory
profiles. It contains no API client, no API key handling, and no network calls
other than the Nmap scan explicitly approved by the operator.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class SafetyError(ValueError):
    """An input is outside this tool's intentionally narrow safety scope."""


@dataclass(frozen=True)
class ScanProfile:
    key: str
    description: str
    flags: tuple[str, ...]


# These profiles intentionally exclude brute force, exploitation, DoS, evasion,
# arbitrary operator-supplied NSE scripts, OS detection, and UDP scanning.
PROFILES: dict[str, ScanProfile] = {
    "inventory": ScanProfile(
        key="inventory",
        description="Light service inventory of the 100 most common TCP ports.",
        flags=("-sV", "--version-light", "--top-ports", "100", "--open", "-T3"),
    ),
    "web": ScanProfile(
        key="web",
        description="Basic HTTP/S identification and certificate metadata on common web ports.",
        flags=(
            "-sV",
            "--version-light",
            "-p",
            "80,443,8080,8443",
            "--script",
            "http-title,http-headers,ssl-cert",
            "--open",
            "-T3",
        ),
    ),
    "tls": ScanProfile(
        key="tls",
        description="Certificate and cipher inventory on common TLS service ports.",
        flags=(
            "-sV",
            "--version-light",
            "-p",
            "443,8443,993,995,465,587",
            "--script",
            "ssl-cert,ssl-enum-ciphers",
            "--open",
            "-T3",
        ),
    ),
}

HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)$"
)


def require_authorization(acknowledged: bool) -> None:
    if not acknowledged:
        raise SafetyError(
            "Refusing to create or run a scan plan without --authorized. "
            "Use this only for systems you own or are explicitly permitted to assess."
        )


def validate_single_target(value: str) -> str:
    """Accept exactly one hostname or IP address; reject ranges and shell syntax."""
    target = value.strip()
    if not target or any(char.isspace() for char in target) or target.startswith("-"):
        raise SafetyError("Target must be one hostname or IP address, without spaces or flags.")
    if any(token in target for token in ("/", ",", "*", "[", "]", ";", "&", "|")):
        raise SafetyError("Target ranges, CIDRs, wildcards, and shell syntax are not supported.")
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        if not HOST_RE.fullmatch(target):
            raise SafetyError("Target must be a valid hostname or IP address.")
        return target.lower()


def validate_objective(value: str) -> str:
    objective = " ".join(value.split())
    if not objective:
        raise SafetyError("Objective cannot be empty.")
    if len(objective) > 512:
        raise SafetyError("Objective must be 512 characters or fewer.")
    return objective


def keyword_profile(objective: str) -> str:
    """Select a reviewed profile with deterministic local keyword rules."""
    normalized = objective.lower()
    if any(word in normalized for word in ("tls", "ssl", "certificate", "cipher", "encryption")):
        return "tls"
    if any(word in normalized for word in ("web", "http", "https", "website", "site")):
        return "web"
    return "inventory"


def choose_profile(objective: str) -> tuple[ScanProfile, str]:
    profile_name = keyword_profile(objective)
    return (
        PROFILES[profile_name],
        f"Local rules selected '{profile_name}' from the stated objective.",
    )


def command_for(profile: ScanProfile, target: str, xml_path: Path | None = None) -> list[str]:
    command = ["nmap", *profile.flags]
    if xml_path is not None:
        command.extend(["-oX", str(xml_path)])
    command.append(target)
    return command


def render_plan(profile: ScanProfile, target: str, objective: str, selection_note: str) -> str:
    command = command_for(profile, target)
    return "\n".join(
        (
            f"Objective: {objective}",
            f"Target: {target}",
            f"Profile: {profile.key} - {profile.description}",
            f"Selection: {selection_note}",
            "Command preview: " + " ".join(command),
            "Scope: one target; low-impact TCP service metadata only.",
        )
    )


def parse_nmap_xml(path: Path) -> dict[str, Any]:
    """Parse open ports and Nmap NSE script output from an XML scan result."""
    root = ET.parse(path).getroot()
    hosts: list[dict[str, Any]] = []

    for host in root.findall("host"):
        status = host.find("status")
        addresses = [node.get("addr", "unknown") for node in host.findall("address")]
        hostname = host.find("hostnames/hostname")
        ports: list[dict[str, Any]] = []

        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            scripts = [
                {"id": script.get("id", "unknown"), "output": script.get("output", "").strip()}
                for script in port.findall("script")
                if script.get("output", "").strip()
            ]
            ports.append(
                {
                    "port": f"{port.get('portid', '?')}/{port.get('protocol', '?')}",
                    "service": service.get("name", "unknown") if service is not None else "unknown",
                    "product": service.get("product", "") if service is not None else "",
                    "version": service.get("version", "") if service is not None else "",
                    "scripts": scripts,
                }
            )

        hosts.append(
            {
                "address": ", ".join(addresses) or "unknown",
                "hostname": hostname.get("name", "") if hostname is not None else "",
                "status": status.get("state", "unknown") if status is not None else "unknown",
                "open_ports": ports,
            }
        )
    return {"scanner": root.get("scanner", "nmap"), "hosts": hosts}


def local_report(scan: dict[str, Any], show_details: bool) -> str:
    """Render a Markdown inventory report without sending data to any service."""
    lines = ["# Nmap inventory summary", ""]
    hosts = scan["hosts"]
    if not hosts:
        return "\n".join(lines + ["No hosts were found in the XML output."])

    for host in hosts:
        identity = host["address"] + (f" ({host['hostname']})" if host["hostname"] else "")
        lines.extend([f"## {identity}", f"Status: {host['status']}", ""])
        if not host["open_ports"]:
            lines.append("No open ports were recorded by this scan profile.")
        else:
            lines.append("| Port | Service | Product / version |")
            lines.append("|---|---|---|")
            for port in host["open_ports"]:
                product_version = " ".join(filter(None, (port["product"], port["version"]))) or "-"
                lines.append(f"| {port['port']} | {port['service']} | {product_version} |")
        lines.append("")

        if show_details:
            detail_ports = [port for port in host["open_ports"] if port["scripts"]]
            if detail_ports:
                lines.extend(["### Nmap script details", ""])
                for port in detail_ports:
                    for script in port["scripts"]:
                        safe_output = script["output"].replace("```", "'''")
                        lines.extend(
                            (
                                f"#### {port['port']} - {script['id']}",
                                "```text",
                                safe_output,
                                "```",
                                "",
                            )
                        )

    lines.extend(
        (
            "## Review guidance",
            "Confirm every exposed service is expected, limit management interfaces to approved networks, and compare detected versions with vendor support and security guidance. Service banners and scan-script output are inventory evidence, not proof of a vulnerability.",
        )
    )
    return "\n".join(lines)


def plan_action(args: argparse.Namespace) -> int:
    require_authorization(args.authorized)
    target = validate_single_target(args.target)
    objective = validate_objective(args.objective)
    profile, note = choose_profile(objective)
    print(render_plan(profile, target, objective, note))
    return 0


def scan_action(args: argparse.Namespace) -> int:
    require_authorization(args.authorized)
    target = validate_single_target(args.target)
    objective = validate_objective(args.objective)
    if args.timeout < 1:
        raise SafetyError("Timeout must be at least 1 second.")

    profile, note = choose_profile(objective)
    print(render_plan(profile, target, objective, note))
    if not args.execute:
        print("\nDry run only. Re-run with --execute after reviewing the preview.")
        return 0

    nmap = shutil.which("nmap")
    if not nmap:
        raise RuntimeError("Nmap was not found in PATH. Install Nmap and try again.")

    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    xml_path = output_dir / f"nmap-{target.replace(':', '_')}-{timestamp}.xml"
    command = command_for(profile, target, xml_path)
    command[0] = nmap

    print(f"\nRunning approved profile; XML will be saved to: {xml_path}")
    try:
        completed = subprocess.run(command, check=False, timeout=args.timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Nmap exceeded the {args.timeout}-second limit and was stopped.") from exc
    if completed.returncode not in (0, 1):
        raise RuntimeError(f"Nmap exited with status {completed.returncode}.")

    print(f"\nFinished. Analyze the result with:\n  python ai_nmap_assistant.py analyze --xml \"{xml_path}\"")
    return 0


def analyze_action(args: argparse.Namespace) -> int:
    xml_path = Path(args.xml).resolve()
    if not xml_path.is_file():
        raise FileNotFoundError(f"XML file not found: {xml_path}")
    print(local_report(parse_nmap_xml(xml_path), show_details=args.details))
    return 0


def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Authorization-gated offline Nmap inventory helper."
    )
    subparsers = parser.add_subparsers(dest="action", required=True)

    def plan_options(subparser: argparse.ArgumentParser) -> None:
        subparser.add_argument("--target", required=True, help="One authorized hostname or IP address.")
        subparser.add_argument("--objective", required=True, help="Plain-language inventory objective.")
        subparser.add_argument(
            "--authorized",
            action="store_true",
            help="Confirm you own the target or have explicit written permission.",
        )

    plan = subparsers.add_parser("plan", help="Preview an approved scan profile.")
    plan_options(plan)
    plan.set_defaults(handler=plan_action)

    scan = subparsers.add_parser("scan", help="Preview or run an approved profile.")
    plan_options(scan)
    scan.add_argument("--execute", action="store_true", help="Run Nmap after reviewing the preview.")
    scan.add_argument("--output-dir", default="scan-results", help="Directory for XML results.")
    scan.add_argument("--timeout", type=int, default=300, help="Maximum scan duration in seconds (default: 300).")
    scan.set_defaults(handler=scan_action)

    analyze = subparsers.add_parser("analyze", help="Summarize a saved Nmap XML result.")
    analyze.add_argument("--xml", required=True, help="Path to Nmap XML output.")
    analyze.add_argument(
        "--details",
        action="store_true",
        help="Include output from approved Nmap scan scripts, such as TLS certificate details.",
    )
    analyze.set_defaults(handler=analyze_action)
    return parser


def main() -> int:
    args = make_parser().parse_args()
    try:
        return args.handler(args)
    except (SafetyError, FileNotFoundError, RuntimeError, ET.ParseError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
