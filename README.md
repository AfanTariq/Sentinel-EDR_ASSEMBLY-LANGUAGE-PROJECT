# SENTINEL EDR - Enhanced Multi-Layer Detection

Advanced Endpoint Detection & Response system written in x86 Assembly for Windows.

## Features

- **15-Layer Threat Detection** - PPID validation, path analysis, DLL injection detection, registry persistence checking
- **Transparent Scoring System** - See exactly why each process was flagged (15 detection reason flags)
- **Real-Time Monitoring** - Scans all running processes every 3 seconds
- **Interactive Response** - Kill, Allow, or Skip suspicious processes
- **Smart Whitelisting** - Legitimate programs (VMware, Intel Graphics, OneDrive) excluded
- **Color-Coded Output** - Green (safe), Yellow (suspicious), Red (threat)

## Detection Capabilities

- Malware signature matching
- Office document exploits (Word/Excel spawning cmd.exe)
- Process masquerading (fake svchost.exe, csrss.exe)
- Suspicious paths (Temp, Desktop, Fonts folder)
- Orphan processes with vanished parents
- Boot process PID anomalies
- Registry autorun persistence

## Requirements

- Windows OS (32-bit or 64-bit)
- MASM32 SDK
- Administrator privileges

## Usage
```bash
Sentinel_EDR.exe
```

Press **Q** or **ESC** to quit.

## Educational Purpose

This is a learning project demonstrating EDR concepts and Windows internals. Not for production use.

## License

MIT License - Free to use, modify, and learn from.
