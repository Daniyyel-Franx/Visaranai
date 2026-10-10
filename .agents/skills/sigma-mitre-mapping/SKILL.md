---
name: sigma-mitre-mapping
description: Use when implementing or testing the Sigma detection engine (sigma_engine.py) or writing Sigma rule test cases.
---

| IDs | Explanation (What It Detects) | How It Works (Mechanism) |
|---|---|---|
| **MITRE T1059 / T1059.003 / T1204.002** (corrected from T1566.001) / Sigma: *Office Spawns Shell* | Execution via Office parent spawning a command interpreter (`cmd.exe` = T1059.003, `powershell.exe` = T1059.001; T1204.002 when macro doc `.docm`/`.xlsm` is present). Does NOT prove email attachment delivery (`T1566.001`) by itself. | A Sigma selection matches `ParentImage` containing `WINWORD.EXE`/`EXCEL.EXE`/`POWERPNT.EXE` AND `Image` (child) containing `cmd.exe`/`powershell.exe`/`wscript.exe`/`mshta.exe` in Sysmon EID 1. |
| **MITRE T1059.001** / Sigma: *PowerShell Base64 Encoded Command* | Execution via obfuscated PowerShell | Rule matches `-enc`/`-EncodedCommand` flags in `cmd_line` field of Sysmon EID 1 or PowerShell EID 4104 |
| **MITRE T1059.004** / Sigma: *Linux Shell Pipe to Shell* | Execution via Unix shell (curl\|bash pattern) | Matches `auditd` EXECVE records where reconstructed `cmd_line` shows `curl`/`wget` piped into `bash`/`sh` |
| **MITRE T1046 / T1018** / Custom Analytics: *Network Scan Detected* | Discovery — attacker mapping ports/hosts (requires multi-event correlation, not single-event Sigma) | Custom correlation over Zeek `conn.log`: >=5 distinct `(id.resp_h, id.resp_p)` from one `id.orig_h` within 60s, short duration, `conn_state` = `S0`/`REJ`/`RSTO` |
| **MITRE T1110.001 / T1021.004** / Custom Analytics: *SSH Brute-Force & Unusual Source Login* | Credential Access (Password Guessing) + Lateral Movement via SSH (requires temporal/source/target correlation) | Correlates `sshd` Failed -> Accepted for same `(src_ip, dst_host)` within 300s, or `sshd` Accepted + Zeek `conn.log` port 22 from unseen source |
| **MITRE T1071.001** / Custom Analytics: *Zeek Beaconing Connection* | C2 channel (note: `T1105` file transfer over channel requires Zeek `files.log`, currently unsupported) | Custom correlation measures inter-connection time delta to the same `resp_h` across >=4 flows in a session window (low variance) |
| **MITRE T1003.008** / Sigma: *Suspicious Read of /etc/shadow* | Credential access on Linux (requires actual `file_activity` evidence, NOT solely a `sudo` command string) | `auditd` file-watch rule triggers when `file.path == '/etc/shadow'` from any process other than `passwd`/`login`/`sshd` |
| **MITRE T1048 / T1041** / Custom Analytics: *Abnormal Outbound Data Volume* | Exfiltration over network / C2 channel (`T1041` only when C2 is corroborated) | Custom correlation flags asymmetric `orig_bytes` vs `resp_bytes` in `conn.log` |

---

## Recommended Additions & Corrections
| IDs | Explanation (What It Detects) | How It Works (Mechanism) |
|---|---|---|
| **MITRE T1547.001** / Sigma: *Suspicious Registry Run Key Modification* | Persistence via Windows Run keys | Sysmon EID 13 (`RegistryEvent: Value Set`) matches writes to `HKCU\...\Run` or `HKLM\...\Run` from a non-standard process |
| **MITRE T1053.003** / Sigma: *Cron Job Created or Modified* | Persistence via Linux cron | `auditd` file-watch on `/etc/cron.d/`, `/etc/crontab`, `/var/spool/cron/` triggers on write (requires auditd file watch events) |
| **MITRE T1070.004** / Sigma: *Indicator Removal — File Deletion* | Defense evasion — attacker clears logs or deletes dropped tools | Sysmon EID 23 (`FileDelete`) or `auditd` unlink syscall watch on log directories/temp paths |
| **MITRE T1027** / Sigma & Analytics: *Obfuscated PowerShell/Bash Patterns* | Defense evasion — payload obfuscation beyond simple Base64 | Pattern-based rule flagging `IEX`, `-ExecutionPolicy Bypass` + `-WindowStyle Hidden`, or `eval $(echo ... \| base64 -d)` |
| **MITRE T1548.003** (corrected from T1548.001) / Analytics: *Suspicious Sudo Usage* | Privilege escalation via Sudo and Sudo Caching (note: `T1548.001` is Setuid/Setgid, NOT sudo) | Matches `sudo` command invocations (`auth.log` / `auditd` `EXECVE`); invocation alone does not prove file-read success |
| **MITRE T1068** / Sigma: *Known Vulnerable Driver/Service Load* (Windows) | Privilege escalation via exploit (Future: Sysmon EID 6/7 not yet enabled in Milestone 3 core set) | Sysmon EID 6/7 (`DriverLoad`/`ImageLoad`) matched against a known-vulnerable hash/name list |

## Single-Event Sigma vs Custom Correlation Boundary
- **Single-Event Sigma (`sigma_engine.py`)**: Stateless per-event YAML rules evaluated via pySigma AST + OCSF field pipeline (`office_spawns_shell`, `office_spawns_cmd`, `office_spawns_powershell`, `office_macro_doc_execution`, `powershell_encoded_command`, `powershell_suspicious_flags`, `linux_shell_pipe_to_shell`, `shadow_file_read`, `lsass_process_access`).
- **Custom Correlation Analytics (`correlation_engine.py`)**: Multi-event stateful/windowed/threshold analytics (`CORR-SSH-BRUTE`, `CORR-SSH-UNUSUAL-SRC`, `CORR-ZEEK-SCAN`, `CORR-ZEEK-BEACON`, `CORR-ZEEK-EXFIL`, `CORR-SUDO-ACTIVITY`), labeled `detection_source="custom_correlation"`.
- **Sysmon `RuleName` Guard**: Sysmon `EventData.RuleName` is preserved as raw metadata in `unmapped.sysmon.RuleName`, NEVER trusted blindly as an ATT&CK classification.


Testing requirement: every technique tag the engine outputs must cite
the matched event's evidence (mirror the existing
test_attack_technique_labels_grounded pattern in the test suite).