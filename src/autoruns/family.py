"""The kinds of autostart, and how a row is marked."""

# The kinds of autostart, and which `source` values belong to each.
#
# One long table of everything answers "what starts on this machine" and
# nothing else. The questions people bring to an autorun list are narrower —
# what did somebody put in the registry, what is in the Startup folder, what is
# scheduled — and those are different mechanisms, checked in different places.
# A table each puts the comparison where it belongs: among its own kind.
#
# Matched by prefix. Order is the order they are shown: logon first, being both
# the largest and the most often abused.
FAMILIES = (
    ("logon", ("run", "registry", "winlogon", "windows-load", "cmd-autorun",
               "active-setup", "gp-script", "terminal-server", "safeboot-shell")),
    ("explorer", ("explorer", "shell")),
    ("browser", ("browser-helper", "internet-explorer")),
    ("startup", ("startup-folder", "xdg-autostart")),
    ("scheduled", ("scheduled-task", "cron", "anacron", "at", "periodic",
                   "systemd-timer")),
    ("services", ("service", "driver", "systemd", "launch", "rc-")),
    ("boot", ("boot-execute", "known-dll")),
    ("hijack", ("image-hijack", "appinit", "appcert-dll")),
    ("lsa", ("lsa",)),
    ("network", ("winsock", "network-provider")),
    ("print", ("print-monitor", "print-provider")),
    ("office", ("office", "codec")),
)
OTHER = "other"


def family_of(source):
    """Which table a source belongs in. One no family claims goes last, under
    its own heading, rather than being dropped: a script that learns a new
    source would otherwise read it perfectly and show nothing."""
    # The longest prefix wins, so `systemd-timer` is scheduled and `systemd` a
    # service, whichever is listed first.
    best, size = OTHER, 0
    for key, sources in FAMILIES:
        for s in sources:
            if source.startswith(s) and len(s) > size:
                best, size = key, len(s)
    return best


def row_level(signature):
    """How a row is marked, from what the signature said.

    Red for a program that nothing signed, or whose signature does not hold —
    the two findings worth looking at. Yellow when the check itself did not
    answer, or the file is not there: not knowing is not evidence, and colouring
    it red would be an accusation made out of ignorance. Nothing where there was
    nothing to check.
    """
    if signature in ("unsigned", "invalid"):
        return "error"
    if signature in ("unknown", "missing"):
        return "warning"
    return ""
