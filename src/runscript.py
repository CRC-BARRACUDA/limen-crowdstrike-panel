"""Scripts run on a host through RTR's `runscript`: made ready to send, and sent."""

import queue

from rtr import _http


# How long a script may run on the endpoint, and how long Falcon is asked to
# wait for it. Falcon waits 30 seconds unless told otherwise, and then answers
# with whatever the script had printed by then, marked as not complete: a slow
# host came back as `#begin` and nothing else, which read as a machine with
# nothing on it. Kept under the 180 seconds `_http` waits for an answer.
RTR_TIMEOUT = 170

# The most one `runscript -Raw` may carry. The command travels as a single string
# in a REST body, and the figures quoted for RTR sit around 4 KB — so this is set
# below that and enforced when the script is built, where it is a loud failure,
# rather than discovered on a host as empty output.
MAX_SCRIPT_BYTES = 4000

# Falcon's `platform_name`, lowercased, to the script that can read that OS.
# Matched on a prefix because the field is not a closed set: "Windows", "Linux",
# "Mac" and "macOS" have all been seen in the wild.
_SCRIPTS = (("win", "win"), ("mac", "mac"), ("linux", "linux"), ("ubuntu", "linux"),
            ("rhel", "linux"), ("centos", "linux"), ("debian", "linux"),
            ("amazon", "linux"), ("suse", "linux"), ("oracle", "linux"))

# A read runs on a thread of its own, and a thread must not log through `host`:
# the SDK's host bridge writes a frame to stdout and then reads stdin, and that
# is the JSON-RPC pipe. So a thread puts its lines here, and they are logged the
# next time the section is asked about, on the dispatch thread.
_logq = queue.Queue()


class _UnknownOS(Exception):
    """The host's OS is not one the panel can read, so nothing is run on it."""

    def __init__(self, platform):
        super().__init__(f"unsupported OS: {platform}")
        self.platform = platform


def _log(line):
    """Queue a line for the dispatch thread to log. Safe from any thread."""
    _logq.put(line)


def _drain_log(host):
    """Log what the threads queued. Dispatch thread only."""
    while True:
        try:
            host.log(_logq.get_nowait())
        except queue.Empty:
            return


def _minify(script):
    """Drop comment-only and blank lines.

    The comments in the scripts are worth a great deal in their files and
    nothing on the wire, where they are the difference between a command that
    fits and one that may not. Only lines whose first non-space character is `#`
    go — so `echo '#begin'`, which starts with `echo`, is untouched, and no
    string literal is ever cut into.
    """
    kept = [ln for ln in script.split("\n")
            if ln.strip() and not ln.lstrip().startswith("#")]
    return "\n".join(kept) + "\n"


def _ready(label, platform, body):
    """A script as it goes on the wire, checked."""
    # A file checked out with CRLF carries \r on every line of its literals.
    # PowerShell copes; /bin/sh does not, so the script is normalised to LF
    # whichever platform it is for.
    script = _minify(body).replace("\r\n", "\n")
    # The script is sent inside an RTR ```…``` block, so a backtick anywhere in
    # it closes that block early and corrupts the command on the wire. It fails
    # as a script that does not run rather than as an error anybody sees, so it
    # is caught here instead.
    if "`" in script:
        bad = next(n for n, ln in enumerate(script.splitlines(), 1) if "`" in ln)
        raise AssertionError(f"backtick in {label} for {platform}, line {bad}")
    if len(script) > MAX_SCRIPT_BYTES:
        raise AssertionError(
            f"{label} for {platform} is {len(script)}B, over the "
            f"{MAX_SCRIPT_BYTES}B a single runscript may carry — split it")
    return label, script


def _scripts_for(platform, passes, bodies, limit):
    """The scripts for a Falcon `platform_name`, ready to send, as (label, script).

    `passes` names the scripts per OS and `bodies` holds them. Raises
    [`_UnknownOS`] rather than guessing: a shell script sent to a Windows host
    does not fail cleanly — it comes back empty, and the host then reads as a
    machine with nothing to report. Falcon also lists iOS, Android and Kubernetes
    nodes; none can be read this way.
    """
    p = (platform or "").strip().lower()
    which = next((kind for prefix, kind in _SCRIPTS if p.startswith(prefix)), None)
    if which is None:
        raise _UnknownOS(platform or "(not reported)")
    return [_ready(label, platform, bodies[name].replace("__LIMIT__", str(int(limit))))
            for label, name in passes[which]]


def _rtr_one(hid, passes, token, base, then=None):
    """Run `passes` — (label, script), in order — on ONE host, over a session of
    their own, and return what they printed.

    `then`, when given, is asked for more passes once those have run — it is
    handed what they printed — and its passes go over the same session: for a
    second question that depends on the answer to the first.

    Raises on failure; the caller turns that into the read's error. Never
    touches `host`: this runs on a thread, and only the dispatch thread may use
    the JSON-RPC pipe.
    """
    st, init = _http(
        "POST",
        f"{base}/real-time-response/combined/batch-init-session/v1",
        token,
        {"host_ids": [hid], "timeout": 120},
    )
    batch_id = init.get("batch_id")
    if not batch_id:
        raise RuntimeError(f"no RTR session (RTR enabled for this host?) HTTP {st}")
    resources = init.get("resources") or {}
    if isinstance(resources, dict):
        for r in resources.values():
            for e in r.get("errors") or []:
                raise RuntimeError(str(e.get("message", e)))

    # One session, then each pass over it. Their outputs are concatenated: a
    # parser only ever sees lines, so it neither knows nor needs to know that
    # they arrived in several pieces.
    collected, troubles = [], []
    queue_ = list(passes)
    while queue_ or then:
        if not queue_:
            # The first passes are in: what they printed decides what is asked
            # next. Asked once.
            ask, then = then, None
            queue_ = list(ask("\n".join(collected)))
            continue
        label, script = queue_.pop(0)
        # `-Timeout` before `-Raw`: the raw block ends at a fence, and anything
        # after that fence is ambiguous, so no argument goes there.
        command_string = f"runscript -Timeout={RTR_TIMEOUT} -Raw=```" + script + "```"
        st, res = _http(
            "POST",
            f"{base}/real-time-response/combined/batch-admin-command/v1"
            f"?timeout={RTR_TIMEOUT}&timeout_duration={RTR_TIMEOUT}s",
            token,
            {
                "batch_id": batch_id,
                "base_command": "runscript",
                "command_string": command_string,
            },
        )
        per_host = (res.get("combined", {}).get("resources", {}) or {}).get(hid)
        if per_host is None:
            troubles.append(f"{label}: no answer (HTTP {st})")
            continue
        stdout = per_host.get("stdout") or ""
        if "#begin" in stdout:
            collected.append(stdout)
            if per_host.get("complete") is False:
                # Falcon stopped waiting before the script finished: what
                # there is of the answer is kept, and said to be a part.
                troubles.append(f"{label}: not finished after {RTR_TIMEOUT} s — "
                                "what is shown may be only a part")
            # What the script wrote to its error stream while it ran. Not a
            # failure — the rows it sent are good — but when it sent none,
            # this is the only account of why.
            said = " ".join((per_host.get("stderr") or "").split())
            if said:
                collected.append("#stderr=" + said[:300] + "\n")
            continue
        # A script prints `#begin` before doing anything, so its absence does
        # not mean "nothing here" — it means the pass did not run. One pass
        # failing is not the host failing, so it is recorded and the rest go on.
        stderr = (per_host.get("stderr") or "").strip()
        errs = "; ".join(str(e.get("message", e)) for e in per_host.get("errors") or [])
        troubles.append(f"{label}: {errs or stderr or 'did not run'}")

    if not collected:
        # Every pass failed, so there is nothing to show and a reason to give.
        raise RuntimeError("; ".join(troubles) or "the script did not run on this host")
    if troubles:
        # Some of the picture is missing, and the reader has to know which part
        # rather than be handed a short list that looks complete.
        collected.append("#err=" + "; ".join(troubles) + "\n")
    return "\n".join(collected)
