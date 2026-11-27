# Capstone EDR

Capstone EDR is a small Endpoint Detection and Response (EDR) tool for a
single Windows PC. It watches programs as they read files. When a program
tries to read a file in a folder you've marked as protected, or when the code
doing the reading isn't backed by any file on disk (a common sign of injected
malicious code), Capstone EDR pauses the read and asks you whether to allow it.

> **Use Capstone EDR only on a computer you own.** It works by injecting code
> into other programs, so it needs administrator rights, and security software
> may treat it as suspicious (see [Windows Security](#windows-security)). It is a
> student capstone project, not a replacement for antivirus software, and it
> has known gaps (see [Known limitations](#known-limitations)).

---

## Contents

1. [Requirements](#requirements)
2. [Installing](#installing)
3. [First run](#first-run)
4. [Configuring protection](#configuring-protection)
5. [Answering an alert](#answering-an-alert)
6. [Checking that it works](#checking-that-it-works)
7. [The Monitored processes tab](#the-monitored-processes-tab)
8. [Closing Capstone EDR](#closing-capstone-edr)
9. [Windows Security](#windows-security)
10. [Known limitations](#known-limitations)
11. [Troubleshooting](#troubleshooting)
12. [Reporting bugs and getting help](#reporting-bugs-and-getting-help)
13. [Uninstalling](#uninstalling)
14. [Building from source](#building-from-source)

---

## Requirements

- 64-bit Windows 10 or Windows 11
- An administrator account (you'll be asked to approve admin rights on launch)

Nothing else needs to be installed. The release includes its own Java runtime,
and the C++ components don't need the Visual C++ Redistributable.

## Installing

1. Download `CapstoneEDR-<version>-win-x64.zip` from the
   [Releases page](https://github.com/zackerydsburch/CapstoneEDR/releases).
2. Right-click the zip and choose **Extract All**. Pick a permanent location,
   for example `C:\Tools\CapstoneEDR`.
3. Open the extracted `CapstoneEDR` folder. It should contain:
   - `CapstoneEDR.exe` - the program you run
   - `injector.exe` and `read_guard.dll` - the parts that protect other programs
   - `EDRConsole.jar` - the console window
   - `runtime` - the bundled Java runtime
   - `README.md` - this file

   **Keep these files together in one folder.** Capstone EDR won't start if
   any of them is missing.
4. Double-click **`CapstoneEDR.exe`**.
   - If Windows shows **"Windows protected your PC"** (SmartScreen), click
     **More info**, then **Run anyway**. This appears because the program isn't
     digitally signed.
   - When Windows asks **"Do you want to allow this app to make changes to
     your device?"**, click **Yes**. Capstone EDR needs administrator rights to
     protect other programs.

## First run

The console window opens with a welcome message pointing you to this README.
Tick **Don't show this again** if you don't want to see it on later launches.

Before anything is useful, add at least one protected folder (next section).
From the moment the console starts, it protects every program you open,
using the settings in the **Configuration** tab.

## Configuring protection

Open the **Configuration** tab. Changes take effect only when you click
**Save and apply**. Your settings are saved to
`%APPDATA%\CapstoneEDR\config.properties` and kept between launches.

### Protected folders

Click **Add folder...** and choose a folder. Any attempt by a protected
program to read a file inside that folder (or any of its subfolders) raises an
alert. Select a folder and click **Remove** to stop protecting it.

Programs that are already protected get the updated folder list as soon as you
save. You don't need to restart them.

### Which programs to protect

- **Protect every new program, except the exclusions** (the default) - every
  program you start after the console is running is protected, except the
  ones in the **Excluded programs** list.
- **Protect only the programs listed** - only programs named in the **Only
  protect these programs** list are protected. Useful for testing.

To add a program to either list, type its file name (for example
`notepad.exe`) and click **Add**.

**Excluded programs** starts with several parts of the Windows desktop
(`explorer.exe`, the Start menu, search, and text input). While a protected
program waits for your answer to an alert, it is paused. If that program were
the taskbar or the Start menu, your desktop would appear to freeze. You can
remove these exclusions if you understand that risk.

Some programs are **never** protected, whatever your settings:

- Core Windows processes (such as `csrss.exe`, `lsass.exe`, `svchost.exe`),
  because injecting into them can crash or hang Windows.
- Windows services, because nobody is at the console to answer their alerts.
- 32-bit programs, because this version can only protect 64-bit programs.
- Capstone EDR's own processes and security software such as Microsoft
  Defender.

### Programs that were already running

By default, programs that were already open when the console started are left
alone. Tick **Also protect programs that were already running when the console
started** to protect them too. Closing and reopening a program also works.

## Answering an alert

When a protected program tries a read that needs your decision, the console
beeps, comes to the front, and shows a card under **Pending decisions** on the
**Alerts** tab. The program is paused until you answer.

| Field | Meaning |
|---|---|
| **Kind** | The type of activity. `FILE` means a file read. |
| **Program** | The program trying to read, and its process ID (PID). |
| **Subject** | The file it is trying to read. |
| **Detail** | Which code inside the program made the read, whether that code is digitally signed and by whom, and the **Reason** for the alert. |

The **Reason** is one of:

- `protected path` - the file is inside one of your protected folders.
- `unbacked caller` - the code making the read isn't loaded from any file on
  disk. Legitimate programs rarely do this; injected malicious code often does.
- `protected path + unbacked caller` - both.

Choose:

- **Allow** - the read goes ahead and the program continues normally.
- **Kill** - the read is blocked. The program gets an "Access is denied" error
  for that file. (The program itself keeps running.)
- **No answer for 2 minutes** - the read is blocked automatically, as if you
  had clicked Kill. Capstone EDR never allows a read you haven't approved.

**How to decide:** Allow reads you expect - for example, you just opened that
file yourself in that program. Block reads you didn't cause, reads by programs
that have no reason to touch that folder, and anything with
`unbacked caller` or `[UNSIGNED or signature invalid]` that you can't explain.
When in doubt, block it: the worst case is that a program can't open one file.

## Checking that it works

1. With the console running, add a test folder (for example
   `C:\Users\<you>\Documents\Protected`) and put a text file in it. Click
   **Save and apply**.
2. Open a **new** Command Prompt window (Start > type `cmd`). Wait a second or
   two.
3. On the **Monitored processes** tab, check that `cmd.exe` shows **Protected**.
4. In the Command Prompt, type:

   ```
   type "C:\Users\<you>\Documents\Protected\test.txt"
   ```

5. An alert card should appear. Click **Allow** and the file's contents print.
   Try again and click **Kill**: you should see `Access is denied.`

Note: Windows 11's Notepad does **not** trigger alerts when opening files
(see [Known limitations](#known-limitations)), so use Command Prompt or
PowerShell (`Get-Content "<path>"`) to test.

## The Monitored processes tab

Lists every running program that Capstone EDR has dealt with:

| Status | Meaning |
|---|---|
| **Protected** | Capstone EDR is active inside this program. |
| **Injecting...** | Protection is being set up (normally under a second). |
| **Skipped - ...** | The program can't be protected (a Windows service or a 32-bit program). |
| **Failed - see log** | Protection couldn't be set up. The **Alerts** tab's activity log says why. |
| **NOT PROTECTED - injector.exe missing** | See [Windows Security](#windows-security). |

Programs disappear from the list when they close.

## Closing Capstone EDR

When you close the console, protected programs can no longer ask you about
reads. They don't fall back to allowing them: every read of a protected
folder is **denied** until those programs are restarted (this is called
failing closed). The console warns you about this before it exits.

Only one copy of the console can run at a time. If you start a second one,
you'll see "port 9999 is already in use".

## Windows Security

Capstone EDR works by injecting code into other programs. That is also what
some malware does, so Microsoft Defender and other security software may flag
or remove parts of Capstone EDR, most often `injector.exe`.

**If `injector.exe` is removed while the console is running**, the console
shows a warning and the status bar turns red: programs started from then on
are **not protected**. Programs that were already protected still are.

To restore it:

1. Open **Windows Security > Virus & threat protection > Protection history**.
2. Find the entry for `injector.exe`, open it, and choose **Actions > Allow
   on device** (or **Restore**).
3. If the file doesn't come back, extract `injector.exe` from the release zip
   into the Capstone EDR folder again.
4. To stop it happening again, go to **Virus & threat protection settings >
   Exclusions > Add or remove exclusions** and add the Capstone EDR folder.
   Only do this if you downloaded Capstone EDR from the official releases page.

When `injector.exe` is back, the console notices automatically and starts
protecting new programs again.

## Known limitations

- **Only one way of reading files is watched.** Capstone EDR hooks the Windows
  `ReadFile` function. Programs can read files in other ways that it doesn't
  see:
  - by mapping a file into memory (`CreateFileW` with `CreateFileMapping`).
    Windows 11's Notepad opens files this way, so Notepad reads don't raise
    alerts;
  - by reading another program's memory directly (`ReadProcessMemory`).
- **There's a short gap when a program starts.** Programs are protected about a
  second after they start. Anything read in that first second isn't checked.
- **32-bit programs and Windows services aren't protected** (see
  [Which programs to protect](#which-programs-to-protect)).
- **Protection is per program.** Programs open before the console started
  aren't protected unless you turn on that option.
- **Many protected programs at once hasn't been fully tested.** It is expected
  to work, but heavy use may expose bugs. Please report them.
- **The executables aren't digitally signed**, which causes the SmartScreen and
  Defender behavior described above.

## Troubleshooting

| Problem | What to do |
|---|---|
| "Capstone EDR is missing a file" | Re-extract the whole release zip into one folder and run `CapstoneEDR.exe` from there. If the missing file is `injector.exe`, see [Windows Security](#windows-security). |
| "Could not start its console (Java)" | Make sure the `runtime` folder is next to `CapstoneEDR.exe`. |
| "Port 9999 is already in use" | Capstone EDR is already running; check the taskbar. Another program using port 9999 also causes this. |
| Nothing happens when reading a protected file | Check that the program shows **Protected** on the Monitored processes tab, that you clicked **Save and apply**, and that the program reads with `ReadFile` (Notepad doesn't). Open a new program window after saving if the old one isn't listed. |
| A program keeps getting "Access is denied" | The console is closed, or you didn't answer within 2 minutes. Start the console and restart the program. |
| Alerts appear for files you didn't expect | Check the **Reason**. `unbacked caller` alerts can come from programs that generate code at runtime. Add the program to **Excluded programs** if you trust it. |

To see the console's full log output, open an **administrator** Command
Prompt in the Capstone EDR folder and run:

```
runtime\bin\java.exe -jar EDRConsole.jar
```

## Reporting bugs and getting help

Capstone EDR is a single-developer project with no help desk. Report bugs and
ask questions on the project's [GitHub Issues page](https://github.com/zackerydsburch/CapstoneEDR/issues).
Please include:

- your Windows version (Start > Settings > System > About);
- what you did, what you expected, and what happened;
- the activity log text from the **Alerts** tab, and a screenshot of the
  **Monitored processes** tab if relevant.

Reported bugs are reproduced and fixed in an isolated test virtual machine,
then released as a new version on the Releases page.

## Uninstalling

1. Close the console (confirm the warning).
2. Restart any programs that were protected, or restart the PC.
3. Delete the Capstone EDR folder.
4. To remove your settings, delete `%APPDATA%\CapstoneEDR`.
5. If you added a Windows Security exclusion for the folder, remove it.

---

## Building from source

For developers only. Users should download a release instead.

Requirements: Visual Studio with the C++ build tools, CMake 3.20+, a JDK 17+
(`javac`, `jar` and `jlink` on PATH), and Git.

```
git clone --recurse-submodules https://github.com/zackerydsburch/CapstoneEDR.git
cd CapstoneEDR
powershell -ExecutionPolicy Bypass -File .\package.ps1 -Version <x.y.z>
```

Run this from **Developer PowerShell for Visual Studio**. The release zip is
written to `dist\`.

### Project layout

| File | Purpose |
|---|---|
| `cpp_payload/launcher.cpp` | `CapstoneEDR.exe`: requests admin rights and starts the console. |
| `cpp_payload/injector.cpp` | Injects `read_guard.dll` into a process by PID and sets its protected folders. Skips Windows services and 32-bit processes. |
| `cpp_payload/read_guard.cpp` | The `ReadFile` hook: resolves the file path, checks protected folders, inspects the caller, and asks the console. |
| `cpp_payload/trampoline.*` | x64 inline-hook primitive, using the Zydis disassembler to relocate whole instructions. |
| `cpp_payload/module_attribution.*` | Works out whether the calling code is backed by a file on disk and whether it's signed. |
| `cpp_payload/ipc_common.*` | The fail-closed connection to the console (127.0.0.1:9999). Any failure, or no answer within 2 minutes, denies the read. |
| `java_ui/EDRConsole.java` | The console: alert server, process watcher, configuration and the Monitored processes view. |
| `package.ps1` | Builds everything and assembles the release zip. |

The console and the hook talk over a simple line protocol:
`kind|pid|subject|detail\n` in, a single byte `A` (allow) or `K` (deny) back.
