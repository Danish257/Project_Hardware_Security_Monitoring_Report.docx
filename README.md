# Project 30: Hardware-Level Security Monitoring System

A complete Python desktop simulation of the virtual CPU security monitor
described in the project brief. It runs locally with Python's standard
Tkinter library. All simulation logic is in Python; there is no browser
interface or third-party runtime dependency.

The desktop uses a dark navy theme with bright text, blue controls,
coloured event decisions, register tiles and a protected-memory colour map.

Start with `py simulation.py` in Windows PowerShell, or double-click
`START_SIMULATION.bat`. The standalone Python file contains both the model
and interface. See `START_HERE.txt` for Roman Urdu setup and demonstration
instructions. A standard Python 3 installation with Tcl/Tk is required.

## Project coverage

| Requirement | Working simulation |
| --- | --- |
| CPU registers | AX, BX, CX, DX, SP, CS, DS and IP values displayed live |
| Flags | Flags word and virtual CF, ZF and IF indicators |
| Memory access | Interactive 256-byte memory map, read/write operations, bounds checking and protected region |
| Interrupts | Vector policy for 21h, 60h, 13h and unexpected requests |
| Privileged operations | USER/SUPERVISOR policy for virtual CLI and STI |
| Suspicious activity | ALLOWED/BLOCKED/DETECTED decisions, event counts and timestamped log |
| Register integrity | Changed SP/CS/DS baselines detected and restored |
| Working presentation | 18-step automatic demo, manual stepping, pause, resume and reset |
| Evidence | Complete session state/log as JSON; event table as CSV |

## Rules and model conventions

- Normal virtual memory addresses are 0000h-007Fh and 00C0h-00FFh.
  USER read/write access to 0080h-00BFh is blocked. SUPERVISOR can
  access that region. Out-of-bounds requests are blocked in both modes.
- 21h and 60h interrupt requests are allowed. 13h is SUPERVISOR-only.
  All other vectors are blocked. These are policy checks in a teaching
  model, not operating-system interrupt hooks or hardware interrupts.
- CLI and STI clear/set virtual IF only in SUPERVISOR mode. They are
  blocked without changing IF in USER mode. The model has no asynchronous
  interrupt delivery; IF is displayed to explain privileged instructions.
- SP=FF00h, CS=1000h and DS=2000h are critical-register baselines.
  Unexpected changes are detected and immediately restored in either
  mode. These values do not address the separate 256-byte flat memory.
- AX receives successful memory reads. ZF is set for a zero read and
  cleared for a nonzero read. BX records the attempted address modulo
  65536; DX records the requested interrupt vector.
- CX counts events modulo 65536. IP advances by one per event. CX/IP
  are maintained automatically and cannot be edited manually.
- Virtual CF is a monitor convention: 1 for BLOCKED/DETECTED, 0 for
  ALLOWED. It does not emulate every x86 flags rule.
- The memory map is a privileged observer view of the simulation. Its
  visibility does not bypass the policy applied to CPU read/write requests.
- Switching the demo mode is an operator control, not authentication.
  Mode changes do not increment the security-event counter.
- Reset and a new guided demo clear current session state and log.
  Pause preserves state. Manual operations end the guided sequence;
  a subsequent guided run starts clean. Export before starting a new
  demonstration if you need to retain the earlier evidence.
- Exports preserve all session events and never overwrite an existing
  file. CSV stores the event list; JSON includes memory, flags, registers,
  counters, mode and all events. Exporting during a demo pauses it first.

## Expected demonstration result

18 events: 9 ALLOWED, 6 BLOCKED and 3 DETECTED/restored. There are 9
alerts because both blocked and detected events count as alerts. Final
state includes SUPERVISOR mode, memory[0020h]=2Ah, memory[0090h]=AAh,
SP=FF00h, CS=1000h, DS=2000h and virtual IF=1.

The same 18 scenarios can run in a terminal without opening a window:

```powershell
py .\simulation.py --demo
```

## Verification

Run the supplied standard-library tests from the extracted project folder:

```powershell
py -m unittest discover -s tests -v
```

Desktop checks open actual Tk widgets and require a desktop display.
They cover manual button behavior, animation callbacks, pause/resume,
reset, full stepping, visible event detail, memory selection, export and
policy enforcement. The delivered verification result is in
`VERIFICATION.txt`. Tests were run with a virtual display in the available
Linux environment; the Windows launcher is supplied for the user's PC.

## Scope

This program models virtual CPU state. It does not inspect or change a
real CPU, kernel memory or operating-system privileges. It is not a full
x86 emulator. The original brief's Assembly/COAL focus remains a separate
course requirement; this deliverable is the requested Python simulation.
