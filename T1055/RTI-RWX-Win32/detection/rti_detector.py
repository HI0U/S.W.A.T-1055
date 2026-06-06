#!/usr/bin/env python3
"""
RTI chain detector - Wazuh Active Response script.

Variant : T1055 / Remote Thread Injection (Win32, RWX-backed)
Repo    : S.W.A.T-1055/T1055/RTI-RWX-Win32/
Install : /var/ossec/active-response/bin/rti_detector.py  (must be executable)

Triggered by Wazuh rule 110003 (Sysmon EventID 8, CreateRemoteThread).
Reads the trigger alert from STDIN, scans /var/ossec/logs/alerts/alerts.json
for related events within LOOKBACK_MINUTES, and emits one detection per
correlated RTI chain to /var/ossec/logs/rti_detections.json. Wazuh ingests
that file as JSON and rule 100501 promotes it to a critical alert.

Correlation key
    ProcessGuid of the attacker process. Stable across PID reuse and the
    only field present in every event of the RTI causal chain:

        EventID 1  ProcessCreate      processGuid
        EventID 10 ProcessAccess      sourceProcessGUID
        EventID 8  CreateRemoteThread sourceProcessGuid
        EventID 5  ProcessTerminate   processGuid

Chain accepted when (1, 10, 8) are present in monotonically increasing
utcTime; EventID 5 is required for the chain to be considered complete but
the chain is still recorded if the attacker process is still running.

After a chain is confirmed, the script looks for EventID 1 events whose
ParentProcessGuid equals the *victim* ProcessGuid (re-attribution of
processes spawned by the injected code, e.g. calc.exe under notepad.exe).
EventID 7 (ImageLoaded) is used as a fallback when EventID 1 for the child
is missing.

Deduplication
    A file lock plus a guid-existence check inside the lock prevent both
    duplicate writes from concurrent AR invocations and noise from the
    same chain being re-evaluated by successive triggers.
"""

import json
import sys
import os
import fcntl
from collections import defaultdict
from datetime import datetime, timedelta

LOG_FILE = "/var/ossec/logs/active-responses.log"
ALERTS_FILE = "/var/ossec/logs/alerts/alerts.json"
DETECTIONS_FILE = "/var/ossec/logs/rti_detections.json"
LOCK_FILE = "/var/ossec/logs/rti_detector.lock"
LOOKBACK_MINUTES = 1

def log_message(msg):
    try:
        with open(LOG_FILE, "a") as f:
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            f.write(f"{timestamp} - RTI_DETECTOR: {msg}\n")
    except Exception as e:
        print(f"ERROR LOGGING: {e}", file=sys.stderr)


def acquire_lock():
    try:
        lock_fd = os.open(LOCK_FILE, os.O_CREAT | os.O_WRONLY)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return lock_fd
    except (IOError, OSError):
        log_message("Otra instancia ya está ejecutándose, saliendo...")
        return None


def release_lock(lock_fd):
    try:
        if lock_fd:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
            os.close(lock_fd)
            if os.path.exists(LOCK_FILE):
                os.remove(LOCK_FILE)
    except:
        pass


def parse_utc_time(utc_str):
    try:
        return datetime.strptime(utc_str, "%Y-%m-%d %H:%M:%S.%f")
    except:
        try:
            return datetime.strptime(utc_str, "%Y-%m-%d %H:%M:%S")
        except:
            return None


def read_stdin():
    try:
        input_str = sys.stdin.readline().rstrip()

        debug_file = "/tmp/rti_stdin_debug.txt"
        try:
            with open(debug_file, "w") as f:
                f.write(input_str)
        except:
            pass

        if not input_str:
            return None

        data = json.loads(input_str)
        return data

    except json.JSONDecodeError as e:
        log_message(f"Error parseando JSON: {str(e)}")
        log_message(f"JSON line: {e.lineno}, column: {e.colno}")
        log_message(f"Guardado en {debug_file}")
        return None
    except Exception as e:
        log_message(f"Error leyendo STDIN: {type(e).__name__}: {str(e)}")
        return None




def get_recent_events(lookback_minutes=5):
    events = []
    cutoff_time = datetime.now() - timedelta(minutes=lookback_minutes)

    try:
        if not os.path.exists(ALERTS_FILE):
            log_message(f"Error: {ALERTS_FILE} no encontrado")
            return events

        with open(ALERTS_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                try:
                    event = json.loads(line)
                    timestamp_str = event.get("timestamp", "")
                    if timestamp_str:
                        event_time = datetime.strptime(timestamp_str[:19], "%Y-%m-%dT%H:%M:%S")
                        if event_time >= cutoff_time:
                            events.append(event)
                except json.JSONDecodeError:
                    continue

        return events

    except Exception as e:
        log_message(f"Error leyendo alerts.json: {str(e)}")
        return []


def detect_rti_chain(events):
    process_chains = defaultdict(lambda: {"create": None, "access": None, "thread": None, "terminate": None})
    dangerous_access = ["0x1fffff", "0x102a", "0x120a", "0x142a"]

    for event in events:
        try:
            rule_id = event.get("rule", {}).get("id")
            if rule_id not in ["110001", "110002", "110003", "110004"]:
                continue

            eventdata = event.get("data", {}).get("win", {}).get("eventdata", {})
            system = event.get("data", {}).get("win", {}).get("system", {})
            event_id = system.get("eventID")
            agent_data = event.get("agent", {})

            if not event_id:
                continue

            if event_id == "1":
                guid = eventdata.get("processGuid")
                if guid:
                    process_chains[guid]["create"] = {
                        "image": eventdata.get("image"),
                        "commandLine": eventdata.get("commandLine"),
                        "parentImage": eventdata.get("parentImage"),
                        "parentCommandLine": eventdata.get("parentCommandLine"),
                        "currentDirectory": eventdata.get("currentDirectory"),
                        "user": eventdata.get("user"),
                        "integrityLevel": eventdata.get("integrityLevel"),
                        "hashes": eventdata.get("hashes"),
                        "parentProcessId": eventdata.get("parentProcessId"),
                        "utc_time": parse_utc_time(eventdata.get("utcTime")),
                        "processId": eventdata.get("processId"),
                        "agent_name": agent_data.get("name"),
                        "agent_id": agent_data.get("id"),
                        "agent_ip": agent_data.get("ip")
                    }

            elif event_id == "10":
                granted = eventdata.get("grantedAccess", "").lower()
                if any(dangerous in granted for dangerous in dangerous_access):
                    source_guid = eventdata.get("sourceProcessGUID")
                    if source_guid:
                        process_chains[source_guid]["access"] = {
                            "target_guid": eventdata.get("targetProcessGUID"),
                            "target_image": eventdata.get("targetImage"),
                            "target_processId": eventdata.get("targetProcessId"),
                            "granted_access": granted,
                            "call_trace": eventdata.get("callTrace"),
                            "source_image": eventdata.get("sourceImage"),
                            "source_processId": eventdata.get("sourceProcessId"),
                            "target_user": eventdata.get("targetUser"),
                            "utc_time": parse_utc_time(eventdata.get("utcTime"))
                        }

            elif event_id == "8":
                source_guid = eventdata.get("sourceProcessGuid")
                if source_guid:
                    process_chains[source_guid]["thread"] = {
                        "target_guid": eventdata.get("targetProcessGuid"),
                        "target_image": eventdata.get("targetImage"),
                        "target_processId": eventdata.get("targetProcessId"),
                        "new_thread_id": eventdata.get("newThreadId"),
                        "start_address": eventdata.get("startAddress"),
                        "source_image": eventdata.get("sourceImage"),
                        "source_processId": eventdata.get("sourceProcessId"),
                        "utc_time": parse_utc_time(eventdata.get("utcTime"))
                    }

            elif event_id == "5":
                guid = eventdata.get("processGuid")
                if guid:
                    process_chains[guid]["terminate"] = {
                        "image": eventdata.get("image"),
                        "utc_time": parse_utc_time(eventdata.get("utcTime")),
                        "processId": eventdata.get("processId"),
                        "user": eventdata.get("user")
                    }

        except Exception as e:
            log_message(f"Error procesando evento: {str(e)}")
            continue

    complete_chains = {}

    for guid, chain in process_chains.items():
        if all([chain["create"], chain["access"], chain["thread"], chain["terminate"]]):
            times = [chain["create"]["utc_time"], chain["access"]["utc_time"],
                     chain["thread"]["utc_time"], chain["terminate"]["utc_time"]]
            if None not in times and times == sorted(times):
                complete_chains[guid] = chain
        elif all([chain["create"], chain["access"], chain["thread"]]):
            times = [chain["create"]["utc_time"], chain["access"]["utc_time"],
                     chain["thread"]["utc_time"]]
            if None not in times and times == sorted(times):
                complete_chains[guid] = chain


    return complete_chains


def find_child_processes(rti_chains, lookback_minutes=1):
    child_processes = {}
    cutoff_time = datetime.now() - timedelta(minutes=lookback_minutes)

    excluded_processes = [
        "werfault.exe",
        "wermgr.exe",
        "dwm.exe",
        "csrss.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "explorer.exe",
        "taskhost.exe",
        "taskhostw.exe",
        "conhost.exe",
        "audiodg.exe",
        "sihost.exe",
        "runtimebroker.exe",
        "dllhost.exe",
        "backgroundtaskhost.exe",
    ]

    all_events = []
    try:
        if os.path.exists(ALERTS_FILE):
            with open(ALERTS_FILE, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    try:
                        event = json.loads(line)
                        timestamp_str = event.get("timestamp", "")
                        if timestamp_str:
                            event_time = datetime.strptime(timestamp_str[:19], "%Y-%m-%dT%H:%M:%S")
                            if event_time >= cutoff_time:
                                all_events.append(event)
                    except:
                        continue
    except Exception as e:
        log_message(f"Error leyendo eventos para buscar procesos hijos: {str(e)}")
        return child_processes


    for guid, chain in rti_chains.items():
        target_guid = None
        thread_time = None

        if chain.get('thread'):
            target_guid = chain['thread'].get('target_guid')
            thread_time = chain['thread'].get('utc_time')
        elif chain.get('access'):
            target_guid = chain['access'].get('target_guid')

        if not target_guid or not thread_time:
            continue

        children = []
        eventid7_candidates = []

        for event in all_events:
            try:
                eventdata = event.get("data", {}).get("win", {}).get("eventdata", {})
                system = event.get("data", {}).get("win", {}).get("system", {})
                event_id = system.get("eventID")

                if event_id == "1":
                    parent_guid = eventdata.get("parentProcessGuid")
                    event_time = parse_utc_time(eventdata.get("utcTime"))

                    if parent_guid == target_guid and event_time and thread_time:
                        if event_time >= thread_time:
                            image_path = eventdata.get("image", "")
                            image_path_lower = image_path.lower() if image_path else ""
                            normalized_path = image_path_lower.replace('\\', '/')
                            image_name = os.path.basename(normalized_path) if normalized_path else ""

                            if image_name in excluded_processes:
                                continue
                            children.append({
                                "image": eventdata.get("image"),
                                "commandLine": eventdata.get("commandLine"),
                                "processId": eventdata.get("processId"),
                                "processGuid": eventdata.get("processGuid"),
                                "utc_time": event_time,
                                "user": eventdata.get("user"),
                                "hashes": eventdata.get("hashes")
                            })
                elif event_id == "7":
                    process_guid = eventdata.get("ProcessGuid") or eventdata.get("processGuid")
                    process_image = (eventdata.get("Image") or eventdata.get("image") or "").lower()
                    utc_time_str = eventdata.get("UtcTime") or eventdata.get("utcTime")
                    event_time = parse_utc_time(utc_time_str) if utc_time_str else None

                    if event_time and thread_time and event_time >= thread_time:
                        if process_guid != target_guid:
                            image_path_lower = process_image
                            normalized_path = image_path_lower.replace('\\', '/')
                            image_name = os.path.basename(normalized_path) if normalized_path else ""
                            if image_name not in excluded_processes:
                                process_image_orig = eventdata.get("Image") or eventdata.get("image") or "N/A"
                                eventid7_candidates.append({
                                    "process_guid": process_guid,
                                    "image": process_image_orig,
                                    "processId": eventdata.get("ProcessId") or eventdata.get("processId") or "N/A",
                                    "image_loaded": eventdata.get("ImageLoaded") or eventdata.get("imageLoaded") or "N/A",
                                    "utc_time": event_time,
                                    "user": eventdata.get("User") or eventdata.get("user") or "N/A"
                                })
            except Exception as e:
                log_message(f"Error procesando evento para procesos hijos: {str(e)}")
                continue

        if len(children) == 0 and eventid7_candidates:
            max_time_after_injection = timedelta(seconds=10)
            valid_candidates = []

            for candidate in eventid7_candidates:
                time_diff = candidate['utc_time'] - thread_time
                if time_diff <= max_time_after_injection and time_diff.total_seconds() >= 0:
                    valid_candidates.append(candidate)

            if valid_candidates:
                for candidate in valid_candidates:
                    children.append({
                        "image": candidate['image'],
                        "commandLine": f"{candidate['image']} (detectado vía EventID 7 - EventID 1 no disponible, correlacionado con RTI)",
                        "processId": candidate['processId'],
                        "processGuid": candidate['process_guid'],
                        "utc_time": candidate['utc_time'],
                        "user": candidate['user'],
                        "hashes": "N/A (detectado vía EventID 7)",
                        "detection_method": "EventID 7 (ImageLoaded) - correlacionado con RTI"
                    })


        if children:
            child_processes[guid] = children

    return child_processes


def generate_process_tree(chain, child_processes=None):
    parent_image = chain['create'].get('parentImage', 'N/A')
    parent_pid = chain['create'].get('parentProcessId', 'N/A')
    parent_cmd = chain['create'].get('parentCommandLine', 'N/A')
    if len(parent_cmd) > 60:
        parent_cmd = parent_cmd[:57] + "..."

    malicious_image = chain['create'].get('image', 'N/A')
    malicious_pid = chain['create'].get('processId', 'N/A')
    malicious_cmd = chain['create'].get('commandLine', 'N/A')
    if len(malicious_cmd) > 60:
        malicious_cmd = malicious_cmd[:57] + "..."

    target_image = chain['access'].get('target_image', 'N/A')
    target_pid = chain['access'].get('target_processId', 'N/A')

    tree = f"""Process Tree:
{parent_image} (PID: {parent_pid})
  └─ {parent_cmd}
     │
     ├─> {malicious_image} (PID: {malicious_pid}) [MALICIOUS]
     │   └─ {malicious_cmd}
     │      │
     │      ├─> OpenProcess({chain['access'].get('granted_access', 'N/A').upper()})
     │      │   └─> Target: {target_image} (PID: {target_pid}) [VICTIM]
     │      │
     │      ├─> VirtualAllocEx() → RWX Memory
     │      │   └─> Address: {chain['thread'].get('start_address', 'N/A')}
     │      │
     │      ├─> WriteProcessMemory()
     │      │
     │      └─> CreateRemoteThread()
     │          └─> Thread ID: {chain['thread'].get('new_thread_id', 'N/A')}
     │              └─> Code executed in: {target_image} (PID: {target_pid})"""

    if child_processes:
        for child in child_processes:
            child_image = child.get('image', 'N/A')
            child_pid = child.get('processId', 'N/A')
            child_cmd = child.get('commandLine', 'N/A')
            if len(child_cmd) > 60:
                child_cmd = child_cmd[:57] + "..."
            tree += f"""
     │              │
     │              └─> Child Process Created: {child_image} (PID: {child_pid}) [SHELLCODE EXECUTED]
     │                  └─ {child_cmd}"""

    if chain.get('terminate'):
        tree += f"""
     │
     └─> Process Terminated: {chain['terminate'].get('image', 'N/A')}"""

    return tree


def generate_alert_summary(guid, chain, child_processes=None):
    t_create = chain['create']['utc_time']

    if chain.get('terminate'):
        t_terminate = chain['terminate']['utc_time']
        duration_ms = (t_terminate - t_create).total_seconds() * 1000
        duration_text = f"{duration_ms:.2f} ms"
    else:
        t_thread = chain['thread']['utc_time']
        duration_ms = (t_thread - t_create).total_seconds() * 1000
        duration_text = f"{duration_ms:.2f} ms"

    hashes = chain['create'].get('hashes', '')
    sha256 = "N/A"
    if 'SHA256=' in hashes:
        sha256 = hashes.split('SHA256=')[1].split(',')[0]

    process_tree = generate_process_tree(chain, child_processes)

    summary = f"""
{'='*80}
RTI CHAIN DETECTED - CRITICAL ALERT
{'='*80}
Agent: {chain['create']['agent_name']} ({chain['create']['agent_ip']})
Process GUID: {guid}

{process_tree}

Timeline ({duration_text}):
  1. Process Created: {chain['create']['image']}
     PID: {chain['create']['processId']}
     User: {chain['create']['user']}
     Command: {chain['create']['commandLine']}
     Parent: {chain['create'].get('parentImage', 'N/A')} (PID: {chain['create'].get('parentProcessId', 'N/A')})

  2. Dangerous Access: {chain['access']['granted_access'].upper()}
     Target: {chain['access']['target_image']} (PID {chain['access']['target_processId']})

  3. Thread Injected: Thread ID {chain['thread']['new_thread_id']}
     Start Address: {chain['thread']['start_address']}"""

    if child_processes:
        summary += f"""

  CHILD PROCESSES CREATED BY INJECTED CODE ({len(child_processes)}):"""
        for i, child in enumerate(child_processes, 1):
            child_hashes = child.get('hashes', '')
            child_sha256 = "N/A"
            if 'SHA256=' in child_hashes:
                child_sha256 = child_hashes.split('SHA256=')[1].split(',')[0]
            summary += f"""
     {i}. {child.get('image', 'N/A')} (PID: {child.get('processId', 'N/A')})
        Command: {child.get('commandLine', 'N/A')}
        User: {child.get('user', 'N/A')}
        SHA256: {child_sha256}"""

    if chain.get('terminate'):
        summary += f"""

  4. Attacker Process Terminated: {chain['terminate']['image']} (PID: {chain['terminate'].get('processId', 'N/A')})
     Termination Time: {chain['terminate']['utc_time']}"""
    else:
        summary += f"""

  4. Attacker Process Status: {chain['create']['image']} (PID: {chain['create']['processId']}) still running"""

    summary += f"""

Hash SHA256: {sha256}
MITRE ATT&CK: T1055 (Process Injection)
Severity: CRITICAL
{'='*80}
"""
    return summary


def save_detection_json(guid, chain, agent_info=None, child_processes=None):
    try:
        existing_guids = set()
        if os.path.exists(DETECTIONS_FILE):
            try:
                with open(DETECTIONS_FILE, "r") as f:
                    for line in f:
                        try:
                            detection = json.loads(line)
                            existing_guids.add(detection.get('guid'))
                        except:
                            continue
            except Exception as e:
                log_message(f"Error leyendo detecciones existentes: {str(e)}")

        if guid in existing_guids:
            return False

        t_create = chain['create']['utc_time']
        if chain.get('terminate'):
            t_terminate = chain['terminate']['utc_time']
            duration_ms = (t_terminate - t_create).total_seconds() * 1000
        else:
            t_thread = chain['thread']['utc_time']
            duration_ms = (t_thread - t_create).total_seconds() * 1000

        hashes = chain['create'].get('hashes', '')
        sha256 = "N/A"
        if 'SHA256=' in hashes:
            sha256 = hashes.split('SHA256=')[1].split(',')[0]

        if agent_info:
            agent_name = agent_info.get('name', chain['create']['agent_name'])
            agent_id = agent_info.get('id', chain['create'].get('agent_id', ''))
            agent_ip = agent_info.get('ip', chain['create']['agent_ip'])
        else:
            agent_name = chain['create']['agent_name']
            agent_id = chain['create'].get('agent_id', '')
            agent_ip = chain['create']['agent_ip']

        process_tree = generate_process_tree(chain, child_processes)

        detection = {
            "alert_type": "RTI_CHAIN_DETECTED",
            "guid": guid,
            "timestamp": datetime.now().isoformat(),
            "severity": "CRITICAL",
            "agent_name": agent_name,
            "agent_id": str(agent_id),
            "agent_ip": agent_ip,
            "parent_process_image": chain['create'].get('parentImage', 'N/A'),
            "parent_process_pid": str(chain['create'].get('parentProcessId', 'N/A')),
            "parent_process_command": chain['create'].get('parentCommandLine', 'N/A'),
            "malicious_process_image": chain['create']['image'],
            "malicious_process_pid": str(chain['create']['processId']),
            "malicious_process_command": chain['create']['commandLine'],
            "malicious_process_user": chain['create']['user'],
            "malicious_process_sha256": sha256,
            "target_process_image": chain['access']['target_image'],
            "target_process_pid": str(chain['access']['target_processId']),
            "process_tree": process_tree,
            "rti_agent_name": agent_name,
            "rti_agent_id": str(agent_id),
            "rti_agent_ip": agent_ip,
            "injection_access_rights": chain['access']['granted_access'],
            "injection_thread_id": str(chain['thread']['new_thread_id']),
            "injection_start_address": chain['thread']['start_address'],
            "attack_technique": "Remote Thread Injection",
            "attack_mitre_id": "T1055",
            "attack_duration_ms": str(round(duration_ms, 2)),
            "process_terminated": "yes" if chain.get('terminate') else "no",
            "child_processes_count": str(len(child_processes)) if child_processes else "0"
        }

        if child_processes:
            for i, child in enumerate(child_processes, 1):
                child_hashes = child.get('hashes', '')
                child_sha256 = "N/A"
                if 'SHA256=' in child_hashes:
                    child_sha256 = child_hashes.split('SHA256=')[1].split(',')[0]
                detection[f"child_process_{i}_image"] = child.get('image', 'N/A')
                detection[f"child_process_{i}_pid"] = str(child.get('processId', 'N/A'))
                detection[f"child_process_{i}_command"] = child.get('commandLine', 'N/A')
                detection[f"child_process_{i}_sha256"] = child_sha256
                detection[f"child_process_{i}_user"] = child.get('user', 'N/A')
                detection[f"child_process_{i}_guid"] = child.get('processGuid', 'N/A')

        with open(DETECTIONS_FILE, "a+") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                f.seek(0, os.SEEK_SET)
                current_content = f.read()

                if guid in current_content:
                    for line in current_content.split('\n'):
                        if line.strip():
                            try:
                                existing_detection = json.loads(line)
                                if existing_detection.get('guid') == guid:
                                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                                    return False
                            except:
                                continue

                f.seek(0, os.SEEK_END)
                f.write(json.dumps(detection) + "\n")
                f.flush()
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)

        return True

    except Exception as e:
        log_message(f"Error guardando JSON: {str(e)}")
        import traceback
        log_message(f"Traceback: {traceback.format_exc()}")
        return False


def main():
    lock_fd = acquire_lock()
    if not lock_fd:
        sys.exit(0)

    try:
        stdin_data = read_stdin()
        if not stdin_data:
            sys.exit(1)

        command = stdin_data.get("command", "")
        if command != "add":
            sys.exit(0)

        log_message("RTI Chain Detector iniciado (Active Response)")

        alert = stdin_data.get("parameters", {}).get("alert", {})
        agent_info = {
            "name": alert.get("agent", {}).get("name", ""),
            "id": alert.get("agent", {}).get("id", ""),
            "ip": alert.get("agent", {}).get("ip", "")
        }


        trigger_guid = None
        try:
            eventdata = alert.get("data", {}).get("win", {}).get("eventdata", {})
            trigger_guid = eventdata.get("sourceProcessGuid") or eventdata.get("processGuid")
        except:
            pass

        recent_events = get_recent_events(lookback_minutes=LOOKBACK_MINUTES)
        if not recent_events:
            log_message(f"Sin eventos recientes en {ALERTS_FILE} (¿log_alert_level<=1 y reglas 11000x activas?)")
            sys.exit(0)

        rti_chains = detect_rti_chain(recent_events)

        if not rti_chains:
            rti_rules = sum(1 for e in recent_events if e.get("rule", {}).get("id") in ("110001", "110002", "110003", "110004"))
            log_message(f"Trigger OK pero sin cadena RTI ({rti_rules} eventos 11000x en ventana {LOOKBACK_MINUTES}m)")
            sys.exit(0)

        log_message(f"ALERTA: {len(rti_chains)} cadena(s) RTI detectada(s)")

        child_processes_dict = find_child_processes(rti_chains, lookback_minutes=LOOKBACK_MINUTES)
        if not child_processes_dict:
            child_processes_dict = {}

        for guid, chain in rti_chains.items():
            child_processes = child_processes_dict.get(guid, None)
            is_new = save_detection_json(guid, chain, agent_info, child_processes)
            if not is_new:
                continue

            summary = generate_alert_summary(guid, chain, child_processes)
            for line in summary.strip().split('\n'):
                if line.strip():
                    log_message(line)


    finally:
        release_lock(lock_fd)

    sys.exit(0)


if __name__ == "__main__":
    main()
