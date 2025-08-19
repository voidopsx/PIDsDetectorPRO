# 🕵️‍♂️ PIDsDetectorPRO

**PIDsDetectorPRO** is an advanced Windows process forensics tool
designed to hunt stealthy threats and anomalous behavior in real time.\
Forget standard task managers --- this is a **blue-team grade scanner**
built for precision, speed, and zero false positives.

------------------------------------------------------------------------

## 🚀 Features

-   **Heuristic Scoring Engine** → Assigns risk scores per process based
    on anomalies.\
-   **Memory Forensics**:
    -   RWX private regions
    -   Manual-mapped executables (no file on disk)
    -   Patched PE headers
-   **Hook Detection**:
    -   Inline function hooks
    -   IAT/EAT anomalies
    -   Suspicious shellcode injection
-   **Stealth Patching**:
    -   AMSI bypass detection
    -   ETW tampering
    -   Anti-debug artifacts
-   **Module Analysis**:
    -   Unsigned or off-path DLLs
    -   NoPath memory-only modules
-   **Behavioral Indicators**:
    -   Suspicious threads outside main image
    -   External IPv4 connections
    -   Hidden parent/child anomalies

------------------------------------------------------------------------

## 📊 Output

The tool prints a structured table with all running processes, each with
a **score** and detailed anomaly flags:

    PID   Score  Name           prx rpx pehdr hiloQ hooks etw amsi dbg unsig offp nodll nopth conn
    5048  87     Spotify.exe    42   30   0     0     2    0   0    1   0     1    63    0     2

Legend: - **prx/rpx** → Private/Read-Write-Execute memory pages\
- **pehdr** → Patched PE headers\
- **hiloQ** → Remote/suspicious thread queues\
- **hooks** → Inline/IAT hooks detected\
- **etw/amsi** → Event Tracing & AMSI patching\
- **unsig/offp/nopath** → Unsigned, off-path, or memory-only modules\
- **conn** → External network connections

------------------------------------------------------------------------

## 🛡️ Why PIDsDetectorPRO?

-   Built for **incident response** and **live hunting**.\
-   Cuts through stealth techniques: process hollowing, manual maps,
    in-memory malware.\
-   Zero-bloat **C++ engine**, no dependencies, runs in console.\
-   Battle-tested on real-world environments.

------------------------------------------------------------------------

## ⚡ Usage

``` bash
PIDsDetectorPRO.exe
```

Run as Administrator for full visibility. The tool will enumerate all
processes and display suspicious indicators in a real-time forensic
report.

------------------------------------------------------------------------

## 📜 License

Released under the **MIT License**. Free to use, modify, and integrate.

------------------------------------------------------------------------

## 👤 Author

Developed by **starls** --- pushing Windows forensics to the next
level.
