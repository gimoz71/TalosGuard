"""Incremental dual-channel Windows Event Log collector (Sysmon + Security 4663)."""

from __future__ import annotations

import os
import subprocess
import xml.etree.ElementTree as ET
from typing import Any

from backend.database import TalosDatabase

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
SECURITY_CHANNEL = "Security"

SYSMON_EVENT_IDS = (1, 3, 11, 12, 13, 14, 22)
SECURITY_EVENT_IDS = (4663,)


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def parse_event_xml_node(event_elem: ET.Element, channel: str) -> dict[str, Any]:
    """Normalize a Windows Event XML element into a flat dictionary."""
    event_id = 0
    record_id = 0
    utc_time = ""
    fields: dict[str, str] = {}

    for child in event_elem:
        cname = _local_tag(child.tag)
        if cname == "System":
            for sub in child:
                sname = _local_tag(sub.tag)
                if sname == "EventID" and sub.text:
                    try:
                        event_id = int(sub.text.strip())
                    except ValueError:
                        pass
                elif sname == "EventRecordID" and sub.text:
                    try:
                        record_id = int(sub.text.strip())
                    except ValueError:
                        pass
                elif sname == "TimeCreated":
                    utc_time = sub.attrib.get("SystemTime", "")
        elif cname == "EventData":
            for data_node in child:
                if _local_tag(data_node.tag) == "Data":
                    key = data_node.attrib.get("Name", "")
                    val = (data_node.text or "").strip()
                    if key:
                        fields[key] = val

    # Map both Sysmon and Security 4663 field names into canonical keys
    image = fields.get("Image") or fields.get("ProcessName") or ""
    raw_pid = fields.get("ProcessId") or "0"
    try:
        pid = int(raw_pid, 16) if raw_pid.lower().startswith("0x") else int(raw_pid)
    except ValueError:
        pid = 0

    raw_port = fields.get("DestinationPort") or "0"
    try:
        dest_port = int(raw_port)
    except ValueError:
        dest_port = 0

    return {
        "channel": channel,
        "event_id": event_id,
        "record_id": record_id,
        "utc_time": fields.get("UtcTime") or utc_time,
        "image": image,
        "process_id": pid,
        "process_guid": fields.get("ProcessGuid") or "",
        "command_line": fields.get("CommandLine") or "",
        "parent_image": fields.get("ParentImage") or "",
        "parent_command_line": fields.get("ParentCommandLine") or "",
        "user": fields.get("User") or fields.get("SubjectUserName") or "",
        "integrity_level": fields.get("IntegrityLevel") or "",
        "sha256": next(
            (part.split("=", 1)[1].strip() for part in str(fields.get("Hashes") or "").split(",") if part.strip().upper().startswith("SHA256=")),
            "",
        ),
        "current_directory": fields.get("CurrentDirectory") or "",
        "target_filename": fields.get("TargetFilename") or "",
        "target_object": fields.get("TargetObject") or "",
        "object_name": fields.get("ObjectName") or "",
        "access_mask": fields.get("AccessMask") or "",
        "destination_ip": fields.get("DestinationIp") or "",
        "destination_port": dest_port,
        "destination_hostname": fields.get("DestinationHostname") or "",
        "query_name": fields.get("QueryName") or "",
        "raw_fields": fields,
    }


class EventCollector:
    """Reads only new events from Sysmon and Security channels using SQLite cursors."""

    def __init__(self, db: TalosDatabase) -> None:
        self.db = db
        self.channel_status: dict[str, dict[str, Any]] = {
            SYSMON_CHANNEL: {"accessible": True, "last_error": None},
            SECURITY_CHANNEL: {"accessible": True, "last_error": None},
        }

    def _run_wevtutil(self, args: list[str], timeout: float = 8.0) -> tuple[int, str, str]:
        if os.name != "nt":
            return 1, "", "Non-Windows OS"
        try:
            proc = subprocess.run(
                ["wevtutil.exe", *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                creationflags=CREATE_NO_WINDOW,
            )
            return proc.returncode, proc.stdout, proc.stderr.strip()
        except Exception as exc:
            return 1, "", str(exc)

    def _get_latest_record_id(self, channel: str) -> int | None:
        """Fetch the newest EventRecordID on a channel to initialize tail cursor."""
        rc, stdout, stderr = self._run_wevtutil(["qe", channel, "/c:1", "/rd:true", "/f:xml"])
        if rc != 0:
            self.channel_status[channel] = {"accessible": False, "last_error": stderr or f"rc={rc}"}
            return None
        self.channel_status[channel] = {"accessible": True, "last_error": None}
        if not stdout.strip():
            return 0
        try:
            root = ET.fromstring(stdout.strip())
            parsed = parse_event_xml_node(root, channel)
            return parsed["record_id"]
        except ET.ParseError:
            return 0

    def _poll_channel(
        self,
        channel: str,
        event_ids: tuple[int, ...],
        max_events: int = 100,
    ) -> list[dict[str, Any]]:
        cursor = self.db.get_cursor(channel)
        if cursor is None:
            latest = self._get_latest_record_id(channel)
            if latest is None:
                return []
            self.db.set_cursor(channel, latest)
            return []

        id_expr = " or ".join(f"EventID={eid}" for eid in event_ids)
        xpath = f"*[System[({id_expr}) and EventRecordID>{cursor}]]"
        rc, stdout, stderr = self._run_wevtutil(
            ["qe", channel, f"/q:{xpath}", "/f:xml", "/e:Events", f"/c:{max_events}"]
        )
        if rc != 0:
            self.channel_status[channel] = {"accessible": False, "last_error": stderr or f"rc={rc}"}
            return []

        self.channel_status[channel] = {"accessible": True, "last_error": None}
        xml_text = stdout.strip()
        if not xml_text:
            return []

        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return []

        events: list[dict[str, Any]] = []
        max_seen = cursor
        for node in root:
            if _local_tag(node.tag) != "Event":
                continue
            ev = parse_event_xml_node(node, channel)
            if ev["record_id"] > max_seen:
                max_seen = ev["record_id"]
            events.append(ev)

        if max_seen > cursor:
            self.db.set_cursor(channel, max_seen)

        return events

    def poll_all(self, max_per_channel: int = 100) -> list[dict[str, Any]]:
        """Poll both Sysmon Operational and Security 4663 channels incrementally."""
        collected: list[dict[str, Any]] = []
        collected.extend(self._poll_channel(SYSMON_CHANNEL, SYSMON_EVENT_IDS, max_events=max_per_channel))
        collected.extend(self._poll_channel(SECURITY_CHANNEL, SECURITY_EVENT_IDS, max_events=max_per_channel))
        return collected
