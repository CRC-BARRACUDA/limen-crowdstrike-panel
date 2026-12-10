"""The protection products the panel knows by name, and how each shows itself.

One table, read by both sides: the scripts look for exactly these services and
processes, and the reader names what was found. A product that is not here is
not seen on Linux or macOS, where nothing keeps a register of them; on Windows
workstations the Security Center does, and its entries are shown whether or not
they are known here.
"""

# What a product is, as shown in the Type column.
EDR, AV, MONITOR, AGENT = "edr", "av", "monitor", "agent"

# (product, type, word that recognises it in a Security Center name,
#  Windows services, Linux units or processes, macOS processes) — all names
# lower case, matched whole.
PRODUCTS = (
    ("CrowdStrike Falcon", EDR, "crowdstrike", ("csfalconservice",), ("falcon-sensor", "falcond"), ("falcond", "com.crowdstrike.falcon.agent")),
    ("Microsoft Defender Antivirus", AV, "defender", ("windefend",), (), ()),
    ("Microsoft Defender for Endpoint", EDR, "defender for endpoint", ("sense",), ("mdatp", "wdavdaemon"), ("wdavdaemon",)),
    ("SentinelOne", EDR, "sentinel", ("sentinelagent",), ("sentinelone", "s1-agent"), ("sentineld", "sentinelagent")),
    ("Palo Alto Cortex XDR", EDR, "cortex", ("cyserver",), ("traps_pmd", "pmd"), ("pmd",)),
    ("VMware Carbon Black", EDR, "carbon black", ("cbdefense", "carbonblack"), ("cbagentd", "cbdaemon"), ("cbdefense", "cbosxsensorservice")),
    ("Trellix Endpoint (HX)", EDR, "trellix", ("xagt",), ("xagt",), ("xagt",)),
    ("Trellix / McAfee Endpoint Security", AV, "mcafee", ("mfemms", "masvc", "mfefire"), ("mfetpd", "mfeespd"), ("masvc",)),
    ("Elastic Defend", EDR, "elastic", ("elasticendpoint", "elastic endpoint"), ("elastic-endpoint", "elasticendpoint"), ("elastic-endpoint",)),
    ("Cybereason", EDR, "cybereason", ("cybereasonactiveprobe",), ("cybereason-sensor",), ("cybereasonsensor",)),
    ("FortiEDR", EDR, "fortiedr", ("fortiedr collector service",), ("fortiedrcollector",), ()),
    ("Cylance", EDR, "cylance", ("cylancesvc",), ("cylancesvc",), ("cylancesvc",)),
    ("ESET", AV, "eset", ("ekrn",), ("esets", "efs", "eea"), ("esets_daemon", "eset_daemon")),
    ("Sophos", AV, "sophos", ("sophos endpoint defense service", "savservice", "sophos mcs agent"), ("sophos-spl", "sav-protect"), ("sophosscand", "sophosservicemanager")),
    ("Kaspersky", AV, "kaspersky", ("avp", "klnagent"), ("kesl", "klnagent64"), ("kav",)),
    ("Bitdefender", AV, "bitdefender", ("epsecurityservice", "vsserv", "bdservicehost"), ("bdsec", "bdsecd"), ("bdldaemon",)),
    ("Trend Micro", AV, "trend micro", ("ds_agent", "ntrtscan", "tmbmserver", "tmlisten"), ("ds_agent",), ("icorepluginmgr",)),
    ("Symantec Endpoint Protection", AV, "symantec", ("sepmasterservice",), ("symcfgd", "rtvscand"), ("symdaemon",)),
    ("Malwarebytes", AV, "malwarebytes", ("mbamservice",), (), ("rtprotectiondaemon",)),
    ("Avast", AV, "avast", ("avast! antivirus",), ("avast",), ("com.avast.daemon",)),
    ("AVG", AV, "avg", ("avg antivirus",), (), ()),
    ("Webroot", AV, "webroot", ("wrsvc",), (), ()),
    ("WithSecure / F-Secure", AV, "secure", ("fshoster", "fsdevcon"), ("fsma",), ()),
    ("Dr.Web", AV, "dr.web", ("drwebavservice",), ("drweb-configd",), ()),
    ("ClamAV", AV, "clam", ("clamd",), ("clamav-daemon", "clamd", "clamav-freshclam"), ("clamd",)),
    ("Check Point Endpoint", AV, "check point", ("cpda", "tracsrvwrapper"), (), ()),
    ("Jamf Protect", EDR, "jamf", (), (), ("jamfprotect",)),
    ("Wazuh", MONITOR, "wazuh", ("wazuhsvc", "ossecsvc"), ("wazuh-agent", "wazuh-agentd"), ("wazuh-agentd",)),
    ("Sysmon", MONITOR, "sysmon", ("sysmon", "sysmon64"), ("sysmon",), ()),
    ("osquery", MONITOR, "osquery", ("osqueryd",), ("osqueryd",), ("osqueryd",)),
    ("Linux audit", MONITOR, "auditd", (), ("auditd",), ()),
    ("fail2ban", MONITOR, "fail2ban", (), ("fail2ban", "fail2ban-server"), ()),
    ("CrowdSec", MONITOR, "crowdsec", ("crowdsec",), ("crowdsec",), ()),
    ("Tanium", AGENT, "tanium", ("tanium client",), ("taniumclient",), ("taniumclient",)),
    ("Qualys Cloud Agent", AGENT, "qualys", ("qualysagent",), ("qualys-cloud-agent",), ("qualys-cloud-agent",)),
    ("Rapid7 Insight Agent", AGENT, "rapid7", ("ir_agent",), ("ir_agent",), ("ir_agent",)),
    ("Tenable Nessus Agent", AGENT, "nessus", ("tenable nessus agent",), ("nessusagent", "nessus-service"), ("nessus-service",)),
)

_COLUMN = {"win": 3, "linux": 4, "mac": 5}


def names(os):
    """Every service or process name to look for on `os`, each once."""
    seen = []
    for p in PRODUCTS:
        for n in p[_COLUMN[os]]:
            if n not in seen:
                seen.append(n)
    return seen


def by_name(os, name):
    """The (product, type, word) a found service or process belongs to."""
    low = (name or "").strip().lower()
    return next((p[:3] for p in PRODUCTS if low in p[_COLUMN[os]]), None)


def by_word(display):
    """The (product, type, word) a Security Center name belongs to: the most
    specific word wins, so "Defender for Endpoint" is not plain Defender."""
    low = (display or "").lower()
    hits = [p[:3] for p in PRODUCTS if p[2] in low]
    return max(hits, key=lambda p: len(p[2])) if hits else None
