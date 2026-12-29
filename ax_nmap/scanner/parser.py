from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any


def parse_nmap_xml(xml_path: str | Path) -> dict[str, Any]:
    path = Path(xml_path)
    root = ET.parse(path).getroot()
    hosts: list[dict[str, Any]] = []
    for host_node in root.findall("host"):
        status_node = host_node.find("status")
        status = status_node.get("state", "unknown") if status_node is not None else "unknown"
        addresses = []
        for addr in host_node.findall("address"):
            addresses.append({"address": addr.get("addr", ""), "type": addr.get("addrtype", "")})
        hostnames = [node.get("name", "") for node in host_node.findall("./hostnames/hostname")]
        ports: list[dict[str, Any]] = []
        extraports: list[dict[str, Any]] = []
        ports_node = host_node.find("ports")
        if ports_node is not None:
            for extra_node in ports_node.findall("extraports"):
                extraports.append({
                    "state": extra_node.get("state", "unknown"),
                    "count": int(extra_node.get("count", "0")),
                    "reasons": [dict(reason.attrib) for reason in extra_node.findall("extrareasons")],
                })
        for port_node in host_node.findall("./ports/port"):
            state_node = port_node.find("state")
            service_node = port_node.find("service")
            service = {}
            if service_node is not None:
                service = {key: value for key, value in service_node.attrib.items()}
            scripts = []
            for script_node in port_node.findall("script"):
                scripts.append({"id": script_node.get("id", ""), "output": script_node.get("output", "")})
            ports.append({
                "protocol": port_node.get("protocol", ""),
                "port": int(port_node.get("portid", "0")),
                "state": state_node.get("state", "unknown") if state_node is not None else "unknown",
                "reason": state_node.get("reason", "") if state_node is not None else "",
                "service": service,
                "scripts": scripts,
            })
        state_counts: dict[str, int] = {}
        for port_item in ports:
            state_counts[port_item["state"]] = state_counts.get(port_item["state"], 0) + 1
        for extra_item in extraports:
            state_counts[extra_item["state"]] = state_counts.get(extra_item["state"], 0) + extra_item["count"]
        host_scripts = [
            {"id": node.get("id", ""), "output": node.get("output", "")}
            for node in host_node.findall("script")
        ]
        os_matches = []
        for match in host_node.findall("./os/osmatch"):
            os_matches.append({"name": match.get("name", ""), "accuracy": match.get("accuracy", "")})
        hosts.append({
            "status": status,
            "addresses": addresses,
            "hostnames": hostnames,
            "ports": ports,
            "extraports": extraports,
            "port_state_counts": state_counts,
            "scripts": host_scripts,
            "os_matches": os_matches,
        })
    return {
        "scanner": root.get("scanner", "nmap"),
        "args": root.get("args", ""),
        "start": root.get("start", ""),
        "startstr": root.get("startstr", ""),
        "version": root.get("version", ""),
        "hosts": hosts,
        "finished": root.find("runstats/finished").attrib if root.find("runstats/finished") is not None else {},
    }
