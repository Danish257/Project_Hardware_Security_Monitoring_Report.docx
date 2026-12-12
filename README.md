# Project_Hardware_Security_Monitoring_Report.docx
Built with Python and Tkinter, this desktop simulation demonstrates hardware-level security through a virtual CPU model. It combines memory protection, register integrity monitoring, interrupt authorization, and privilege enforcement with an interactive dashboard, 18 guided scenarios, and exportable audit logs.

Hardware-Level Security Monitoring System
A Python desktop simulation that demonstrates memory protection, register integrity checks, interrupt permissions, and privileged operations on a virtual CPU. The interface displays each request, its security decision, and the resulting changes to registers, flags, and memory.

Developed as Project 30 for Computer Organization & Assembly Language (COAL).
Features
- Dark Tkinter interface with live registers, flag indicators, and a clickable memory map.
- A 256-byte virtual memory model with protected regions and address bounds checking.
- USER and SUPERVISOR modes for comparing access permissions.
- Detection and restoration of unexpected changes to SP, CS, and DS.
- Policy checks for simulated interrupt requests and CLI/STI operations.
- An 18-step guided demonstration with manual stepping, speed selection, pause, resume, and reset.
- Timestamped events, decision counters, and detailed records for individual requests.
- CSV export of events and JSON export of the complete session state.
Requirements
- Python 3 with Tkinter/Tcl/Tk available for the desktop interface.
- A graphical desktop session for the GUI and desktop integration tests.
The application uses Python's standard library. No third-party Python packages are required. The terminal demonstration can run without Tkinter or a graphical display.
Running the application
Clone or download the repository, extract it if necessary, and open a terminal in the directory containing simulation.py.
Windows: PowerShell or CMD
py -3 .\simulation.py
If the Python launcher is unavailable but Python is on PATH:
python .\simulation.py
You can also double-click START_SIMULATION.bat from the extracted project folder.
Linux or macOS
python3 simulation.py
Tkinter must be installed for the Python interpreter used to launch the GUI. To check a Windows installation, run py -3 -m tkinter. On Linux or macOS, use python3 -m tkinter.
Terminal demonstration
Run the same 18 scenarios without opening the desktop window:
py -3 .\simulation.py --demo
On Linux or macOS:
python3 simulation.py --demo
How it works
HardwareMonitor stores the virtual CPU state and applies the security rules. SimulationApp handles the desktop controls and display. DemoRunner sends the guided scenarios through the same monitor methods used by manual requests.

Each completed request produces one of three decisions:
Decision	Meaning
ALLOWED	The request passed its policy check and the model operation was performed.
BLOCKED	The request was rejected because of memory bounds, permissions, or interrupt policy.
DETECTED	An unexpected critical-register change was identified and its baseline value restored.


The interface then updates the registers, flags, counters, memory display, and event log. Invalid input is reported without adding a security event.
Security rules
Numeric inputs use hexadecimal notation. For example, 0090 is a memory address and AA is a byte value.
Operation or resource	Rule
Memory 0000h-007Fh and 00C0h-00FFh	Reads and writes are allowed in both modes.
Protected memory 0080h-00BFh	USER reads and writes are blocked; SUPERVISOR access is allowed.
Addresses outside 0000h-00FFh	Blocked in both modes.
Interrupt vectors 21h and 60h	Allowed in both modes.
Interrupt vector 13h	Allowed only in SUPERVISOR mode.
Other interrupt vectors	Blocked in both modes.
Virtual CLI and STI	SUPERVISOR can clear or set IF; USER requests are blocked and preserve IF.
SP, CS, and DS changes	Values that differ from their baselines are detected and restored in either mode.


Critical-register baselines are SP=FF00h, CS=1000h, and DS=2000h.
Registers and flags
The model displays AX, BX, CX, DX, SP, CS, DS, and IP. A successful memory read loads AX, BX records the attempted memory address, and DX records the requested interrupt vector. CX counts events and IP advances once per event; both wrap at 16 bits and are maintained automatically.
- CF: A project-specific decision indicator: 1 after a blocked or detected event, 0 after an allowed event.
- ZF: Set when a successful memory read returns zero; cleared for a nonzero read.
- IF: The virtual flag changed by permitted CLI/STI requests.
Trying the simulation
Press Reset, then follow these examples. Enter values exactly as shown; the app interprets them as hexadecimal.
Step	Action	Expected result
1	In USER mode, open Memory, enter address 0090 and byte value AA, then click Write.	BLOCKED; the protected byte is unchanged.
2	Select SUPERVISOR and repeat the same write.	ALLOWED; memory at 0090 becomes AA.
3	Click Read while still in SUPERVISOR mode.	ALLOWED; AX displays 00AA.
4	Open Registers, select SP, enter 0004, and click Apply Register Change.	DETECTED; SP returns to FF00.
5	Select USER, open Interrupts, enter vector 13, and click Request Interrupt.	BLOCKED.
6	Select SUPERVISOR and repeat vector 13.	ALLOWED.


For the complete sequence, click Run Full Demo. Use Next Step to advance one scenario at a time, or Pause to stop temporarily. Run Full Demo resumes a paused sequence. Manual actions end the guided sequence; the next guided run starts from a clean state.
Expected full-demo result
18 events | 9 allowed | 6 blocked | 3 detected/restored | 9 alerts
Both blocked and detected events count as alerts. The completed demo ends in SUPERVISOR mode, with memory[0020h]=2Ah, memory[0090h]=AAh, the critical-register baselines restored, and virtual IF set to 1.

These totals apply to a complete guided run. Manual requests can produce different totals.
Saving session evidence
- Save CSV exports the session's event list, including timestamps, modes, decisions, and event details.
- Save JSON exports registers, flags, memory, mode, counters, and all session events.
Exporting pauses a running demo before saving. Choose a new filename for each export; existing files are preserved. Resetting or starting a fresh guided run clears the in-memory session, so export first if you need to keep it. Previously exported files remain available.
Tests
Run the supplied tests from the project directory:
py -3 -m unittest discover -s tests -v
On Linux or macOS:
python3 -m unittest discover -s tests -v
The tests cover access policies, register restoration, flag behavior, event accounting, exports, manual controls, demo timing, pause/resume, reset, and interface updates.

Desktop tests require Tkinter and a graphical display. They are skipped when those requirements are unavailable. To run only the core monitor tests in a terminal:
py -3 -m unittest discover -s tests -p test_monitor.py -v
The supplied VERIFICATION.txt records 25 passing tests with no skips on Linux with Python 3.12.16 and a virtual desktop display. DEMO_OUTPUT.txt contains the recorded terminal demonstration.
Project files
File	Purpose
simulation.py	Virtual CPU model, security policies, desktop interface, demo runner, and export functions.
START_SIMULATION.bat	Windows launcher.
START_HERE.txt	Roman Urdu setup and demonstration instructions.
README.md	Project overview and usage instructions.
tests/test_monitor.py	Core monitor and policy tests.
tests/test_desktop.py	Scenario, export, and desktop integration tests.
DEMO_OUTPUT.txt	Recorded output of the 18-step demonstration.
VERIFICATION.txt	Recorded test results and verification environment.


Scope and limitations
This is an educational software simulation. It operates on its own virtual registers and memory, and does not inspect host CPU registers, kernel memory, or operating-system privileges.

The model does not execute x86 instructions, translate segment addresses, implement a stack, or deliver hardware interrupts. SP, CS, and DS are integrity markers; their baseline values do not index the separate 256-byte memory array. Interrupt permissions and flag behavior follow the project's configured rules rather than a complete x86 specification.

USER/SUPERVISOR selection is a demonstration control without authentication. The memory map is an observer view that can display protected bytes; simulated CPU reads and writes still pass through permission checks. IF illustrates CLI/STI state and does not control asynchronous interrupt delivery in this model.

The project demonstrates COAL concepts through Python and Tkinter. An assembly implementation or emulator backend would require separate development.
Authors
- Danish Javid
- Fatima Javid
Department of Cyber Security, Khawaja Fareed University of Engineering and Information Technology (KFUEIT), Rahim Yar Khan.
