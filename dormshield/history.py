"""Saved-scan history: verify, diff, and the community summary.

Smart R1 decisions 2-4. All three features work from DormShield's own
``--json`` exports:

- ``verify`` re-checks only the items a saved scan flagged, closing the
  audit -> fix -> confirm loop.
- ``diff`` compares a saved scan with a fresh one, counts and items.
- ``community`` merges several students' own voluntary exports into one
  plain-English shared-dorm summary. Nobody scans anybody: each person
  audits their own machine and chooses to share the export. That is how
  a single-player tool touches the "Community Life" half of the Cosmo
  theme without breaking its ethical boundary.
"""

import json
import re
import textwrap

from .checks import Finding, _network_finding_key, summarize
from .report import posture_line, summary_line

SEVERITY_RANK = {"info": 0, "ok": 1, "check": 2, "fix": 3}
FLAGGED = ("fix", "check")


def load_scan_data(text, source="scan file"):
    """Parse and sanity-check one DormShield --json export."""
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ValueError("{} is not valid JSON ({})".format(source, exc))
    if not isinstance(data, dict) or not isinstance(
            data.get("findings"), list):
        raise ValueError(
            "{} does not look like a DormShield --json export "
            "(no findings list)".format(source))
    for finding in data["findings"]:
        if not isinstance(finding, dict) or "title" not in finding \
                or finding.get("severity") not in SEVERITY_RANK:
            raise ValueError(
                "{} contains a finding DormShield cannot read".format(source))
    return data


def infer_finding_key(finding):
    """Stable identity for a finding dict, including pre-key exports."""
    if finding.get("key"):
        return finding["key"]
    title = finding.get("title", "")
    listenerish = ("reachable from" in title
                   or "only reachable from this computer" in title
                   or "Something is listening" in title
                   or "Unknown service on" in title)
    if listenerish:
        match = re.search(r"(UDP )?port (\d+)", title)
        if match:
            protocol = "udp" if match.group(1) else "tcp"
            return "listener:{}:{}".format(protocol, match.group(2))
    return _network_finding_key(Finding(
        finding.get("severity", "info"), title,
        finding.get("explanation", ""), finding.get("fix", "")))


def _by_key(data):
    """Findings keyed by stable identity (last one wins per key)."""
    keyed = {}
    for finding in data["findings"]:
        keyed[infer_finding_key(finding)] = finding
    return keyed


def _counts(data):
    return summarize([Finding(f["severity"], f["title"], "")
                      for f in data["findings"]])


def _is_flagged(finding):
    return finding is not None and finding["severity"] in FLAGGED


# --------------------------------------------------------------------------
# Diff: saved scan vs fresh scan.
# --------------------------------------------------------------------------

def diff_scans(old, new):
    """Compare two scan exports item by item."""
    old_by_key, new_by_key = _by_key(old), _by_key(new)
    resolved, still_open, newly_flagged, changed = [], [], [], []
    for key, old_finding in sorted(old_by_key.items()):
        new_finding = new_by_key.get(key)
        if _is_flagged(old_finding) and not _is_flagged(new_finding):
            resolved.append({"key": key, "was": old_finding,
                             "now": new_finding})
        elif _is_flagged(old_finding) and _is_flagged(new_finding):
            still_open.append({"key": key, "was": old_finding,
                               "now": new_finding})
            if old_finding["severity"] != new_finding["severity"]:
                changed.append({"key": key, "was": old_finding,
                                "now": new_finding})
    for key, new_finding in sorted(new_by_key.items()):
        if _is_flagged(new_finding) and not _is_flagged(old_by_key.get(key)):
            newly_flagged.append({"key": key, "now": new_finding})
    return {
        "old_counts": _counts(old),
        "new_counts": _counts(new),
        "resolved": resolved,
        "still_open": still_open,
        "newly_flagged": newly_flagged,
        "severity_changed": changed,
    }


def _counts_arrow(old_counts, new_counts):
    return "{} fix{} -> {} fix{}, {} to check -> {} to check".format(
        old_counts["fix"], "es" if old_counts["fix"] != 1 else "",
        new_counts["fix"], "es" if new_counts["fix"] != 1 else "",
        old_counts["check"], new_counts["check"])


def render_diff_text(diff):
    lines = ["", "== What changed since the saved scan ==", ""]
    lines.append("Counts: " + _counts_arrow(diff["old_counts"],
                                            diff["new_counts"]) + ".")
    lines.append("Posture now: " + posture_line(diff["new_counts"]))
    if diff["resolved"]:
        lines.append("")
        lines.append("Fixed or no longer flagged ({}):".format(
            len(diff["resolved"])))
        for item in diff["resolved"]:
            now = item["now"]["title"] if item["now"] else \
                "gone from the new scan"
            lines.append(textwrap.fill(
                "- [was {}] {} -> {}".format(
                    item["was"]["severity"].upper(),
                    item["was"]["title"], now),
                width=78, subsequent_indent="  "))
    if diff["still_open"]:
        lines.append("")
        lines.append("Still flagged ({}):".format(len(diff["still_open"])))
        for item in diff["still_open"]:
            lines.append(textwrap.fill(
                "- [{}] {}".format(item["now"]["severity"].upper(),
                                   item["now"]["title"]),
                width=78, subsequent_indent="  "))
    if diff["newly_flagged"]:
        lines.append("")
        lines.append("Newly flagged ({}):".format(
            len(diff["newly_flagged"])))
        for item in diff["newly_flagged"]:
            lines.append(textwrap.fill(
                "- [{}] {}".format(item["now"]["severity"].upper(),
                                   item["now"]["title"]),
                width=78, subsequent_indent="  "))
    if not (diff["resolved"] or diff["still_open"]
            or diff["newly_flagged"]):
        lines.append("")
        lines.append("Nothing flagged then, nothing flagged now.")
    return "\n".join(lines) + "\n"


def diff_to_dict(diff):
    def slim(item):
        out = {"key": item["key"]}
        for side in ("was", "now"):
            finding = item.get(side)
            out[side] = None if finding is None else {
                "severity": finding["severity"], "title": finding["title"]}
        return out

    return {
        "old_counts": diff["old_counts"],
        "new_counts": diff["new_counts"],
        "resolved": [slim(i) for i in diff["resolved"]],
        "still_open": [slim(i) for i in diff["still_open"]],
        "newly_flagged": [slim(i) for i in diff["newly_flagged"]],
        "severity_changed": [slim(i) for i in diff["severity_changed"]],
    }


# --------------------------------------------------------------------------
# Verify: re-check only what a saved scan flagged.
# --------------------------------------------------------------------------

def verify_scan(old, new):
    """Status of every previously flagged item in the fresh scan."""
    new_by_key = _by_key(new)
    items = []
    for key, old_finding in sorted(_by_key(old).items()):
        if not _is_flagged(old_finding):
            continue
        new_finding = new_by_key.get(key)
        if not _is_flagged(new_finding):
            status = "fixed"
        elif SEVERITY_RANK[new_finding["severity"]] < \
                SEVERITY_RANK[old_finding["severity"]]:
            status = "improved"
        else:
            status = "still-open"
        items.append({"key": key, "status": status,
                      "was": old_finding, "now": new_finding})
    counts = {"fixed": 0, "improved": 0, "still-open": 0}
    for item in items:
        counts[item["status"]] += 1
    return {"items": items, "counts": counts,
            "new_counts": _counts(new)}


def render_verify_text(result, sample=False):
    lines = ["DormShield verify - re-checking previously flagged items"]
    if sample:
        lines.append("*** SAMPLE DATA - demo scenario, not a real scan "
                     "of this machine ***")
    counts = result["counts"]
    lines.append("")
    if not result["items"]:
        lines.append("The saved scan flagged nothing, so there is "
                     "nothing to verify. Nice.")
    else:
        lines.append(
            "Of {} previously flagged item{}: {} fixed, {} improved, "
            "{} still open.".format(
                len(result["items"]),
                "s" if len(result["items"]) != 1 else "",
                counts["fixed"], counts["improved"],
                counts["still-open"]))
        for status, heading in (("fixed", "Fixed"),
                                ("improved", "Improved but still flagged"),
                                ("still-open", "Still open")):
            group = [i for i in result["items"] if i["status"] == status]
            if not group:
                continue
            lines.append("")
            lines.append("== {} ({}) ==".format(heading, len(group)))
            for item in group:
                now = item["now"]["title"] if item["now"] else \
                    "gone from the new scan"
                lines.append(textwrap.fill(
                    "- [was {}] {} -> {}".format(
                        item["was"]["severity"].upper(),
                        item["was"]["title"], now),
                    width=78, subsequent_indent="  "))
                if status != "fixed" and item["now"] \
                        and item["now"].get("fix"):
                    lines.append(textwrap.fill(
                        "Do: " + item["now"]["fix"], width=76,
                        initial_indent="    ", subsequent_indent="    "))
    lines.append("")
    lines.append("Fresh scan posture: " + posture_line(result["new_counts"]))
    lines.append("Fresh scan summary: " + summary_line(result["new_counts"]))
    return "\n".join(lines) + "\n"


def verify_to_dict(result):
    return {
        "counts": result["counts"],
        "new_counts": result["new_counts"],
        "items": [{
            "key": item["key"],
            "status": item["status"],
            "was": {"severity": item["was"]["severity"],
                    "title": item["was"]["title"]},
            "now": None if item["now"] is None else {
                "severity": item["now"]["severity"],
                "title": item["now"]["title"]},
        } for item in result["items"]],
    }


# --------------------------------------------------------------------------
# Community: merge voluntary exports into a shared-dorm summary.
# --------------------------------------------------------------------------

# Plain-English collective actions for the patterns a dorm actually shares.
_COLLECTIVE_ACTIONS = [
    ("listener:tcp:445",
     "File sharing is exposed on more than one machine. Agree as a "
     "floor: sharing off by default, or password-protected folders only."),
    ("listener:tcp:23",
     "Telnet is still alive somewhere in the group. It sends passwords "
     "as plain text - help whoever owns it turn it off and use SSH."),
    ("listener:tcp:8080",
     "Dev servers are reachable beyond their owners' laptops. Bind "
     "class projects to 127.0.0.1 unless the floor really needs them."),
    ("gateway:http",
     "Router admin pages answer over plain HTTP. Whoever owns the "
     "router: long unique admin password, HTTPS admin if offered."),
    ("gateway:telnet",
     "A router accepts Telnet logins. That is a whole-network problem, "
     "not one person's - disable it on the router."),
    ("dns:comparison",
     "DNS answers differ between resolvers for someone. Compare notes "
     "on who set that resolver; agree on a known one if nobody chose it."),
    ("firewall:state",
     "At least one computer has its host firewall off or only partly "
     "on. Turning it on is a five-minute group fix before the next "
     "shared-network session."),
]


def community_summary(participants):
    """Aggregate [(label, scan_data), ...] into a shared summary.

    Only voluntary exports are merged; labels are chosen by the people
    sharing, and the output talks about patterns, not rankings - the
    point is collective fixes, not shaming a roommate.
    """
    if len(participants) < 2:
        raise ValueError(
            "community summary needs at least two students' exports")
    people = []
    flagged_by_key = {}
    totals = {"fix": 0, "check": 0, "ok": 0, "info": 0}
    for label, data in participants:
        counts = _counts(data)
        for severity in totals:
            totals[severity] += counts[severity]
        people.append({
            "label": label,
            "counts": counts,
            "posture": posture_line(counts),
            "sample_data": bool(data.get("sample_data")),
        })
        for key, finding in _by_key(data).items():
            if _is_flagged(finding):
                flagged_by_key.setdefault(key, []).append(
                    (label, finding))
    shared = []
    for key, entries in sorted(
            flagged_by_key.items(),
            key=lambda kv: (-len(kv[1]), kv[0])):
        shared.append({
            "key": key,
            "title": entries[0][1]["title"],
            "severity": max((f["severity"] for _, f in entries),
                            key=lambda sev: SEVERITY_RANK[sev]),
            "labels": [label for label, _ in entries],
            "count": len(entries),
        })
    actions = [text for key, text in _COLLECTIVE_ACTIONS
               if key in flagged_by_key]
    return {
        "participants": people,
        "participant_count": len(people),
        "totals": totals,
        "people_with_fixes": sum(1 for p in people if p["counts"]["fix"]),
        "people_with_checks": sum(1 for p in people
                                  if p["counts"]["check"]),
        "shared_patterns": shared,
        "collective_actions": actions,
        "sample_data": any(p["sample_data"] for p in people),
    }


def render_community_text(summary):
    lines = ["DormShield community summary - shared dorm exposure"]
    lines.append(textwrap.fill(
        "Built only from exports each student chose to share. Nobody "
        "scanned anybody else's device.", width=78))
    if summary["sample_data"]:
        lines.append("*** SAMPLE DATA - demo exports, not real students ***")
    lines.append("")
    lines.append(textwrap.fill(
        "{} students shared a scan. Across the group: {}".format(
            summary["participant_count"], summary_line(summary["totals"])),
        width=78))
    lines.append(textwrap.fill(
        "{} of {} {} something to fix; {} {} something to check.".format(
                     summary["people_with_fixes"],
                     summary["participant_count"],
                     "has" if summary["people_with_fixes"] == 1 else "have",
                     summary["people_with_checks"],
                     "has" if summary["people_with_checks"] == 1 else "have"),
        width=78))
    lines.append("")
    lines.append("== Each student ==")
    for person in summary["participants"]:
        lines.append(textwrap.fill(
            "- {}: {} ({})".format(
                person["label"], person["posture"],
                summary_line(person["counts"]).rstrip(".")),
            width=78, subsequent_indent="  "))
    if summary["shared_patterns"]:
        lines.append("")
        lines.append("== Shared patterns (flagged doors, most shared first) ==")
        for pattern in summary["shared_patterns"]:
            lines.append(textwrap.fill(
                "- [{}] {} - flagged for {} of {} ({})".format(
                    pattern["severity"].upper(), pattern["title"],
                    pattern["count"], summary["participant_count"],
                    ", ".join(pattern["labels"])),
                width=78, subsequent_indent="  "))
    if summary["collective_actions"]:
        lines.append("")
        lines.append("== Worth fixing together ==")
        for action in summary["collective_actions"]:
            lines.append(textwrap.fill("- " + action, width=78,
                                       subsequent_indent="  "))
    if not summary["shared_patterns"]:
        lines.append("")
        lines.append("Nothing flagged in any shared scan. Quiet floor.")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Community snapshot-over-time: group diff between two sets of exports.
# --------------------------------------------------------------------------

def _participants_by_label(participants, which):
    by_label = {}
    for label, data in participants:
        if label in by_label:
            raise ValueError(
                "{} snapshot has two exports labelled {!r}; labels must "
                "be unique so students can be matched over time".format(
                    which, label))
        by_label[label] = data
    return by_label


def community_diff(before, after):
    """Group-level before/after diff between two community snapshots.

    ``before`` and ``after`` are [(label, scan_data), ...] sets of
    voluntary exports, matched by label: the same student sharing a
    fresh export next week is how a floor proves it got quieter.
    Students present in only one snapshot are reported as joined/left
    rather than silently dropped, and at least one label must match -
    otherwise there is nothing honest to compare.
    """
    before_by_label = _participants_by_label(before, "before")
    after_by_label = _participants_by_label(after, "after")
    # community_summary validates the >=2 rule for each snapshot.
    before_summary = community_summary(before)
    after_summary = community_summary(after)
    continuing = [label for label, _ in before if label in after_by_label]
    if not continuing:
        raise ValueError(
            "no label appears in both snapshots, so no student can be "
            "matched over time; use the same --labels for both sets")
    left = [label for label, _ in before if label not in after_by_label]
    joined = [label for label, _ in after if label not in before_by_label]

    students = []
    for label in continuing:
        old_counts = _counts(before_by_label[label])
        new_counts = _counts(after_by_label[label])
        old_flagged = (old_counts["fix"], old_counts["check"])
        new_flagged = (new_counts["fix"], new_counts["check"])
        if new_flagged < old_flagged:
            movement = "improved"
        elif new_flagged > old_flagged:
            movement = "worse"
        else:
            movement = "unchanged"
        students.append({
            "label": label,
            "before_counts": old_counts,
            "after_counts": new_counts,
            "before_posture": posture_line(old_counts),
            "after_posture": posture_line(new_counts),
            "movement": movement,
        })

    before_patterns = {p["key"]: p
                       for p in before_summary["shared_patterns"]}
    after_patterns = {p["key"]: p
                      for p in after_summary["shared_patterns"]}
    patterns = []
    for key in sorted(set(before_patterns) | set(after_patterns)):
        old = before_patterns.get(key)
        new = after_patterns.get(key)
        if old and not new:
            status = "resolved"
        elif new and not old:
            status = "new"
        else:
            status = "still-flagged"
        patterns.append({
            "key": key,
            "title": (new or old)["title"],
            "severity": max(
                [p["severity"] for p in (old, new) if p],
                key=lambda sev: SEVERITY_RANK[sev]),
            "before_count": old["count"] if old else 0,
            "after_count": new["count"] if new else 0,
            "status": status,
        })
    status_order = {"resolved": 0, "new": 1, "still-flagged": 2}
    patterns.sort(key=lambda p: (status_order[p["status"]],
                                 -p["before_count"], p["key"]))

    return {
        "before_participant_count": before_summary["participant_count"],
        "after_participant_count": after_summary["participant_count"],
        "before_totals": before_summary["totals"],
        "after_totals": after_summary["totals"],
        "students": students,
        "joined": joined,
        "left": left,
        "patterns": patterns,
        "sample_data": (before_summary["sample_data"]
                        or after_summary["sample_data"]),
    }


def render_community_diff_text(diff):
    lines = ["DormShield community snapshot - dorm before/after"]
    lines.append(textwrap.fill(
        "Two sets of exports each student chose to share, matched by "
        "label. Nobody scanned anybody else's device.", width=78))
    if diff["sample_data"]:
        lines.append("*** SAMPLE DATA - demo exports, not real students ***")
    lines.append("")
    lines.append(textwrap.fill(
        "Group counts ({} students before, {} after): {}.".format(
            diff["before_participant_count"],
            diff["after_participant_count"],
            _counts_arrow(diff["before_totals"], diff["after_totals"])),
        width=78))
    lines.append("")
    lines.append("== Each student who shared both times ==")
    for student in diff["students"]:
        lines.append(textwrap.fill(
            "- {}: {} ({})".format(
                student["label"], student["movement"],
                _counts_arrow(student["before_counts"],
                              student["after_counts"])),
            width=78, subsequent_indent="  "))
        lines.append(textwrap.fill(
            "posture: {} -> {}".format(student["before_posture"],
                                       student["after_posture"]),
            width=76, initial_indent="    ", subsequent_indent="    "))
    if diff["joined"] or diff["left"]:
        lines.append("")
        if diff["joined"]:
            lines.append(textwrap.fill(
                "Joined since the first snapshot: {}. Their counts are "
                "in the group totals above but not in the per-student "
                "movement.".format(", ".join(diff["joined"])), width=78))
        if diff["left"]:
            lines.append(textwrap.fill(
                "Shared only in the first snapshot: {}.".format(
                    ", ".join(diff["left"])), width=78))
    for status, heading in (("resolved", "Patterns resolved group-wide"),
                            ("new", "Patterns newly flagged"),
                            ("still-flagged", "Patterns still flagged")):
        group = [p for p in diff["patterns"] if p["status"] == status]
        if not group:
            continue
        lines.append("")
        lines.append("== {} ({}) ==".format(heading, len(group)))
        for pattern in group:
            lines.append(textwrap.fill(
                "- [{}] {} - flagged for {} before, {} after".format(
                    pattern["severity"].upper(), pattern["title"],
                    pattern["before_count"], pattern["after_count"]),
                width=78, subsequent_indent="  "))
    if not diff["patterns"]:
        lines.append("")
        lines.append("Nothing flagged in either snapshot. Quiet floor, "
                     "both times.")
    return "\n".join(lines) + "\n"
