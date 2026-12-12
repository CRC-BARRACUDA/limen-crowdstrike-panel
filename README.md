# limen-crowdstrike-panel

Everything about **one** CrowdStrike fleet host, on one screen — laid out like a
control panel: a list of sections, one open at a time.

The other fleet modules each ask one question of every host. This asks every
question of one host.

> **Status:** every section in the list works. The scripts for Linux hosts
> have been run on a real machine; those for Windows and macOS hosts in
> Processes, Devices, Licences, Accounts and Security have not yet been tried
> on one. Report is a window of topics so far — the report itself is next.

## Layout

The sections are listed down the left, with the open one beside them. Picking a
section changes only the right-hand side; the chevron at the top of the list
folds it away to give the section the whole width, and it stays folded while
you move between sections and hosts.

An entry that needs a module the panel does not require — Report needs
`report` — is listed all the same, in green: picking it offers to install that
module, and opens once it is in.

The list is Limen's `sidebar` widget. On a Limen too old to have it, the panel
falls back to the same sections as a row of buttons across the top, rather than
sending a screen the host cannot read.

## Sections

| Section | Answered by |
|---|---|
| Overview | the Falcon inventory record — instant, and there for an offline host |
| System | the host itself — **live**, over RTR (`src/sysinfo/`) |
| Network | the host itself — **live**, over RTR (`src/net/`) |
| Apps | the host itself — **live**, over RTR (`src/programs/`) |
| Startup | the host itself — **live**, over RTR (`src/autoruns/`) |
| Processes | the host itself — **live**, over RTR (`src/processes/`) |
| Devices | the host itself — **live**, over RTR (`src/devices/`) |
| Licences | the host itself — **live**, over RTR (`src/licenses/`): Windows and Office activation, the kind of licence, the last five characters of the key. Windows hosts only for now; any other is told so and not asked |
| Accounts | the host itself — **live**, over RTR (`src/accounts/`): who is signed in now, then every other account, then the service accounts |
| Security | the host itself — **live**, over RTR (`src/security/`): protection products, firewall and its rules, disk encryption, hardening — a table each. What Falcon says of the host (policies, containment, detections) is planned |
| Console | the panel itself: what is typed runs on the host, over RTR — see [Console](#console) |
| Files | the panel itself: this PC beside the host — see [Files](#files) |

**Report**, at the end of the list, is not a section but a window over the
open one: every live section as a topic, when it was last scanned (or "Not
scanned"), a Scan button for each and a box to put it in the report; below,
Scan all (one topic after another), Include all topics, Generate report and
Cancel. Generate is grey while a ticked topic has not been scanned. The window
is all there is so far — the report itself is the next step.

A report is built by the `report` module, which the panel does not require.
Without it the Report entry is green, and picking it offers to install the
module; the window opens once it is installed.

The panel needs one other module, `crowdstrike`, for the Falcon token and the
host list. Everything else it reads itself: no fleet module has to be
installed.

## How a live section is read

Every live section — System to Security in the table above — has a reader of
its own. Opening a section reads nothing: it shows **Scan**, or what was read
before. Pressing **Scan** starts an RTR read on a thread and answers at once;
the panel asks again every 0.7 s until the read is done, and stops asking the
moment it is. A finished read is kept and shown with when it was taken —
**Refresh** reads the host again. An offline host cannot be asked, but a read
taken while it was online is still shown.

A read runs a script on the host and is written to Falcon's audit log, which is
why it happens when asked for and at no other time. Reads are kept in memory:
restarting the module forgets them.

Rows a reader marks are coloured — red for what is wrong, yellow for what
could not be told — in Startup, Licences and Security.

## Startup

Shown the way the local `autoruns` module shows a machine: one kind of
autostart at a time — logon, scheduled, services and drivers, … — chosen by the
buttons above the table, each with how many it has.

On a Windows host the program each entry runs is checked for a signature, on
the host, in the same RTR session as the read, and the **Publisher** column says
who signed it and whether that holds: `(Verified) Microsoft Corporation`. Rows
are marked as well: red for a program nothing signed or whose signature does
not hold, yellow for one that could not be checked or is not on the disk. A
line above the table says how many are marked. Linux and macOS have no such
signature, and the column is empty there.

## Where the code is

Each section is a folder under `src/`, and what they share is beside them:

| | |
|---|---|
| `src/net/` | Network: the scripts, the parser, the read, the changes, the screen |
| `src/sysinfo/` | System: the scripts and the read |
| `src/programs/` | Apps: the scripts and the read |
| `src/processes/` | Processes: the scripts and the read |
| `src/devices/` | Devices: the scripts and the read |
| `src/licenses/` | Licences: the script and the read (Windows) |
| `src/accounts/` | Accounts: the scripts and the read |
| `src/security/` | Security: the known products, the scripts and the read |
| `src/autoruns/` | Startup: the scripts, the read, the kinds of autostart, the signature check |
| `src/console/` | Console |
| `src/report/` | Report: the topics window |
| `src/files/` | Files: the two panes, this PC's folders, the host's, the transfers |
| `src/` | the panel frame, the host list, RTR, the script runner, the strings |

The scripts and parsers of most live sections began as those of the fleet
modules — `crowdstrike-sysinfo`, `-network`, `-programs`, `-autoruns`,
`-processes`, `-devices`, `-ms-licenses` — and are the panel's own copies
now: a fix made in one is not made in the other until it is carried over.
Accounts and Security were written for the panel. Each section's strings are in
a folder of the same name under `locales/`.

Each live section opens an RTR session of its own, and opening one is the slow
part. Every script is the panel's now, so the plan is to send all of them over
**one** session, split the output on markers, and hand each part to its parser.

## Console

The Console section is one box, as an SSH session is: the transcript, and the
prompt at the bottom of it. Type, press Enter, and the command runs on the host
over RTR, with the admin tier; its output follows, and a new prompt after it.
Ctrl+ and Ctrl− size the text, Ctrl+0 puts it back, and `clear` (or `cls`)
clears the screen — not the host.

```
C:\Users> cd Public
C:\Users\Public> Get-ChildItem | Select Name
```

* Falcon's own commands — `ls`, `ps`, `cd`, `pwd`, `reg query`, `get`, `kill` … —
  are sent as typed. Anything else is a script: PowerShell on Windows, the shell
  on Linux and macOS, through `runscript -Raw`. A backtick cannot be sent — the
  script travels in a block it would end — and the console says so.
* The prompt is the working directory, as the host reports it (`pwd` after every
  `cd`), on Windows (`C:\Users>`) and elsewhere (`/home $`). A script starts
  there too, and a session Falcon dropped is put back there when it is reopened.
* One command at a time per host. Every command is in Falcon's audit log, and
  in Limen's.

This is why the panel declares `run_hosts`: the console runs what is typed in it.

## Files

Two panes, as Midnight Commander has them: **this PC** on the left, **the host**
on the right, `..` at the top of each to go up — and going up puts the cursor
on the folder you came out of.

| Key | |
|---|---|
| ↑ ↓ PgUp PgDn Home End | move |
| Enter (or double-click) | open a folder, or go up on `..` |
| Backspace | up |
| Tab | the other pane |
| Insert / Space | mark, and move on |
| F5 | copy the marked files (or the one under the cursor) to the other pane |
| F8 / Delete | delete them |
| Ctrl+R | list again |

Copy and delete name every file in Limen's confirmation window first. One copy or
delete runs at a time per host, with how far it has got under the panes and a
notice when it is done.

* **This PC** starts in your home folder. **The host** starts where its console
  last was, or at the top: `C:\` on Windows — above which are the drives — and
  `/` elsewhere.
* **Copying to the host** goes through Falcon's put-file library under a name of
  its own (`limen-…`), is `put` into the folder, renamed to its real name, and
  taken out of the library again. Up to 300 MB a file.
* **A folder goes as one file.** It is packed on this PC as tightly as the
  format allows — a zip for Windows, a gzipped tar elsewhere — sent like any
  file, unpacked on the host, and the archive deleted at both ends. The 300 MB
  is then of the archive. Links inside the folder are left out.
* **What is copied into a home folder is that home's user's** —
  `C:\Users\<name>\…`, `/home/<name>/…`, `/Users/<name>/…` — not SYSTEM's or
  root's, as if they had made it: they are its owner and have full access to
  it, and for a folder to everything in it. On Windows the account is the one the profile
  list says the folder is for (the folder's name need not be the account's); on
  Linux and macOS it is the home folder's own owner.
* **Copying from the host** saves `<name>.7z`. Falcon hands files out only packed,
  password `infected`, so that nothing taken from a host opens by accident.
* **Nothing is overwritten.** A file the other side already has is left as it is
  and said so; a second fetch of the same file is saved as `<name> (1).7z`.
* **From the host, only files are copied** for now; a marked folder is skipped
  and said so. Delete takes folders, with everything in them. A link is removed, never
  followed into — on Windows the walk is done by hand, because Windows
  PowerShell's own recursive delete can follow a directory link and empty what
  it points at.
* The host side has an RTR session of its own, apart from the console's, so a
  copy's `cd` never moves the console's prompt; if Falcon hands both the same
  session, the console's folder is put back.

## Changing a host

Of the sections that read a host, only Network changes anything, and only
through drafts. (Console and Files do what you tell them to: a command typed, a
file copied or deleted — each after its own confirmation where it takes
something away.)

* Right-click an interface — **Edit…**, **Disconnect** / **Connect**, **Delete**
  (virtual interfaces only) — or double-click it to edit; **Add interface…**
  creates one. The edit form takes the address (or DHCP), gateway, DNS (or from
  DHCP), metric, and on Windows the network profile, Private or Public.
* Each of those only **drafts** a change. Drafts are listed under the toolbar,
  checked as they are made, and can be discarded one at a time or all together.
  Nothing has reached the host.
* **Apply changes** opens a window listing every change, the ones that take
  something away marked `!`. If the interface the host reaches Falcon through is
  among them, the window says so plainly: if a change cuts it off, the host
  cannot be reached to undo it. Only on **Apply** is anything sent.

The changes are made in one RTR session, uplink last;
the host is read again straight after, and a notice says what was applied and
what was not. Other actions — containing a host, killing processes — are not
here.

## Permissions

* `network` — the Falcon API.
* `run_hosts` — the live sections read the host with the panel's own scripts,
  Network applies the changes you accepted, the Console runs what is typed in
  it, and Files lists, deletes and copies on the host — all over RTR, with the
  admin tier.
* `filesystem` — Files' left pane is this PC: it lists the folders you go to,
  deletes what you delete there, reads what you copy to a host and writes what
  you copy from one.

Nothing runs elevated on your own machine.

## Requires

* The [`crowdstrike`](https://github.com/CRC-BARRACUDA/limen-crowdstrike) module,
  configured. It owns the credentials; this module owns none. Installing the
  panel installs it.
* Limen 0.36.0 or later for the Report entry: its window, and the offer to
  install what it needs. On an older Limen the rest of the panel works.

Optional:

* The [`report`](https://github.com/CRC-BARRACUDA/limen-report) module, for
  Report. Not installed with the panel; offered when Report is picked.

## Capability

Provides `crowdstrike.panel`.

```
panel {"id": "<device id>"} -> the host's record, and per section where its
                               answer comes from and whether anything answers it
```

## Licence

GPL-3.0-or-later.
