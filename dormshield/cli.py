"""DormShield command-line interface.

Commands:
  scan       audit your own computer, router, and DNS settings
  verify     re-check only what a saved scan flagged
  community  merge roommates' voluntary exports into a shared summary
  explain    plain-English cards about common network topics
  fix-guide  read-only, OS-specific steps to fix a finding yourself

DormShield only ever checks your own machine and your own gateway.
It never scans other people's devices - that boundary is built into
the design, not a prompt you can click past.
"""

import argparse
import json
import os
import sys
import textwrap

from . import __version__
from .checks import run_scan
from .demo import DEMO_SCENARIOS, demo_scan
from .history import (
    community_diff,
    community_summary,
    diff_scans,
    diff_to_dict,
    load_scan_data,
    render_community_diff_text,
    render_community_text,
    render_diff_text,
    render_verify_text,
    verify_scan,
    verify_to_dict,
)
from .fix_guide import (
    OS_NAMES,
    available_fix_guides,
    lookup_fix_guide,
    render_fix_guide,
)
from .knowledge import TOPICS, lookup_topic
from .report import render_html, render_json, render_terminal, result_to_dict


def build_parser():
    parser = argparse.ArgumentParser(
        prog="dormshield",
        description=(
            "DormShield audits YOUR OWN computer, router, and DNS settings "
            "and explains every finding in plain English. It never scans "
            "other people's devices - on a dorm network with hundreds of "
            "strangers, the first thing to secure is your own machine."
        ),
        epilog=(
            "Examples:\n"
            "  python3 -m dormshield scan            audit this computer\n"
            "  python3 -m dormshield scan --demo     see a sample dorm scenario\n"
            "  python3 -m dormshield scan --demo iot IoT-heavy apartment sample\n"
            "  python3 -m dormshield scan --save before.json\n"
            "  python3 -m dormshield verify before.json  re-check flagged items\n"
            "  python3 -m dormshield community --demo    shared-dorm summary\n"
            "  python3 -m dormshield explain telnet  learn what Telnet is\n"
            "  python3 -m dormshield fix-guide telnet  steps to turn it off\n"
            "  python3 -m dormshield community --demo-diff  dorm before/after\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version",
                        version="DormShield " + __version__)
    sub = parser.add_subparsers(dest="command", metavar="command")

    scan = sub.add_parser(
        "scan",
        help="audit your own computer, router, and DNS settings",
        description=(
            "Check which services on this computer are reachable from the "
            "dorm network, whether your router's admin page is exposed, "
            "and who provides your DNS. Every finding comes with a "
            "plain-English explanation and a concrete fix. Only your own "
            "machine and gateway are checked - never other people's devices."
        ),
    )
    scan.add_argument(
        "--demo", nargs="?", const="dorm", default=None,
        choices=sorted(DEMO_SCENARIOS), metavar="SCENARIO",
        help="run against a clearly-labelled SAMPLE scenario instead of "
             "this machine: dorm (default), iot (IoT-heavy apartment), "
             "or locked (locked-down laptop)",
    )
    scan.add_argument(
        "--save", metavar="PATH",
        help="also save the machine-readable JSON export to PATH, for "
             "verify / --diff / community later",
    )
    scan.add_argument(
        "--diff", metavar="OLD.json",
        help="compare this scan with a saved --json export and show "
             "what changed (fixed, still flagged, newly flagged)",
    )
    scan.add_argument(
        "--html", metavar="PATH",
        help="also write a self-contained HTML report to PATH",
    )
    scan.add_argument(
        "--json", action="store_true",
        help="print machine-readable JSON instead of the text report",
    )

    verify = sub.add_parser(
        "verify",
        help="re-check only the items a saved scan flagged",
        description=(
            "Run a fresh scan and report, for every item the saved scan "
            "flagged FIX or CHECK, whether it is fixed, improved, or "
            "still open. Save a scan first with: scan --save before.json"
        ),
    )
    verify.add_argument("saved", metavar="SAVED.json",
                        help="a saved DormShield --json export")
    verify.add_argument(
        "--demo", nargs="?", const="dorm", default=None,
        choices=sorted(DEMO_SCENARIOS), metavar="SCENARIO",
        help="verify against a SAMPLE scenario instead of this machine")
    verify.add_argument("--json", action="store_true",
                        help="print machine-readable JSON")

    community = sub.add_parser(
        "community",
        help="merge roommates' voluntary exports into a shared summary",
        description=(
            "Each student scans their own machine and shares the --json "
            "export; DormShield merges the exports into one plain-English "
            "shared-dorm exposure summary. Nobody scans anybody else."
        ),
    )
    community.add_argument("exports", nargs="*", metavar="EXPORT.json",
                           help="two or more saved --json exports")
    community.add_argument(
        "--demo", action="store_true",
        help="use three labelled SAMPLE exports (dorm, iot, locked)")
    community.add_argument(
        "--before", nargs="+", metavar="EXPORT.json",
        help="snapshot diff: the earlier set of voluntary exports "
             "(use with --after; labels must match between sets)")
    community.add_argument(
        "--after", nargs="+", metavar="EXPORT.json",
        help="snapshot diff: the later set of voluntary exports")
    community.add_argument(
        "--demo-diff", action="store_true",
        help="sample snapshot diff: the same three SAMPLE students, "
             "before and after fixing things")
    community.add_argument(
        "--labels", metavar="A,B,C",
        help="comma-separated names for the exports, in order "
             "(default: Participant 1, Participant 2, ...)")
    community.add_argument("--json", action="store_true",
                           help="print machine-readable JSON")

    explain = sub.add_parser(
        "explain",
        help="plain-English explainer cards (telnet, smb, dns, ...)",
        description=(
            "Short, beginner-friendly cards: what a thing is, why it "
            "matters on a shared dorm network, and what to do about it. "
            "Topics: " + ", ".join(sorted(TOPICS)) + "."
        ),
    )
    explain.add_argument("topic", help="topic to explain, e.g. telnet")

    fix_guide = sub.add_parser(
        "fix-guide",
        help="read-only steps to fix a finding, per operating system",
        description=(
            "Print an exact, ordered walkthrough for fixing one common "
            "finding on macOS, Windows, and Linux. DormShield changes "
            "nothing: it prints the steps and you run or click them "
            "yourself. Guides: " + ", ".join(available_fix_guides()) +
            " (aliases and port numbers work too, e.g. fix-guide 2375)."
        ),
    )
    fix_guide.add_argument(
        "finding", help="finding or topic to fix, e.g. telnet, smb, 2375")
    fix_guide.add_argument(
        "--os", choices=("all",) + OS_NAMES, default="all",
        help="show steps for one operating system only (default: all)")

    return parser


def _load_export(path):
    """Read one saved export; return (data, error_message)."""
    try:
        with open(path, encoding="utf-8") as fh:
            return load_scan_data(fh.read(), source=path), None
    except OSError as exc:
        return None, "Could not read {}: {}".format(
            path, exc.strerror or exc)
    except ValueError as exc:
        return None, str(exc)


def _fresh_result(demo_scenario):
    return demo_scan(demo_scenario) if demo_scenario else run_scan()


def _cmd_scan(args):
    result = _fresh_result(args.demo)

    diff = None
    if args.diff:
        old, error = _load_export(args.diff)
        if error:
            print(error, file=sys.stderr)
            return 2
        diff = diff_scans(old, result_to_dict(result))

    if args.html:
        try:
            with open(args.html, "w", encoding="utf-8") as fh:
                fh.write(render_html(result))
        except OSError as exc:
            print("Could not write HTML report to {}: {}".format(
                args.html, exc.strerror or exc), file=sys.stderr)
            return 1
    if args.save:
        try:
            with open(args.save, "w", encoding="utf-8") as fh:
                fh.write(render_json(result))
        except OSError as exc:
            print("Could not save JSON export to {}: {}".format(
                args.save, exc.strerror or exc), file=sys.stderr)
            return 1

    if args.json:
        if diff is not None:
            payload = {"scan": result_to_dict(result),
                       "diff": diff_to_dict(diff)}
            sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        else:
            sys.stdout.write(render_json(result))
        if args.html:
            print("HTML report written to {}".format(args.html),
                  file=sys.stderr)
        if args.save:
            print("JSON export saved to {}".format(args.save),
                  file=sys.stderr)
    else:
        use_color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        sys.stdout.write(render_terminal(result, color=use_color))
        if diff is not None:
            sys.stdout.write(render_diff_text(diff))
        if args.html:
            print("HTML report written to {}".format(args.html))
        if args.save:
            print("JSON export saved to {}".format(args.save))
    # Findings are information, not errors: a completed scan exits 0.
    return 0


def _cmd_verify(args):
    old, error = _load_export(args.saved)
    if error:
        print(error, file=sys.stderr)
        return 2
    result = _fresh_result(args.demo)
    outcome = verify_scan(old, result_to_dict(result))
    if args.json:
        sys.stdout.write(json.dumps(verify_to_dict(outcome), indent=2)
                         + "\n")
    else:
        sys.stdout.write(render_verify_text(
            outcome, sample=result.demo))
    return 0


def _load_participants(paths, labels):
    """Load [(label, data)] for export paths; return (list, error)."""
    participants = []
    for index, path in enumerate(paths):
        data, error = _load_export(path)
        if error:
            return None, error
        label = labels[index] if labels else \
            "Participant {}".format(index + 1)
        participants.append((label, data))
    return participants, None


def _parse_labels(args, counts):
    """Validate --labels against export counts; return (labels, error)."""
    if not args.labels:
        return None, None
    labels = [label.strip() for label in args.labels.split(",")]
    for count in counts:
        if len(labels) != count:
            return None, ("--labels needs one name per export ({} given, "
                          "{} exports).".format(len(labels), count))
    return labels, None


def _cmd_community(args):
    if args.demo_diff:
        if args.exports or args.before or args.after or args.demo:
            print("--demo-diff stands alone (no exports, --demo, "
                  "--before, or --after).", file=sys.stderr)
            return 2
        before = [
            ("Roommate A (dorm sample)",
             result_to_dict(demo_scan("dorm"))),
            ("Roommate B (IoT sample)",
             result_to_dict(demo_scan("iot"))),
            ("Roommate C (locked sample)",
             result_to_dict(demo_scan("locked"))),
        ]
        after = [
            ("Roommate A (dorm sample)",
             result_to_dict(demo_scan("locked"))),
            ("Roommate B (IoT sample)",
             result_to_dict(demo_scan("dorm"))),
            ("Roommate C (locked sample)",
             result_to_dict(demo_scan("locked"))),
        ]
        diff = community_diff(before, after)
        if args.json:
            sys.stdout.write(json.dumps(diff, indent=2) + "\n")
        else:
            sys.stdout.write(render_community_diff_text(diff))
        return 0
    if args.before or args.after:
        if not (args.before and args.after):
            print("Snapshot diff needs both --before and --after sets.",
                  file=sys.stderr)
            return 2
        if args.exports or args.demo:
            print("Snapshot diff (--before/--after) does not combine "
                  "with plain exports or --demo.", file=sys.stderr)
            return 2
        if len(args.before) < 2 or len(args.after) < 2:
            print("Each snapshot needs at least two students' --json "
                  "exports.", file=sys.stderr)
            return 2
        labels, error = _parse_labels(
            args, (len(args.before), len(args.after)))
        if error:
            print(error, file=sys.stderr)
            return 2
        before, error = _load_participants(args.before, labels)
        if error:
            print(error, file=sys.stderr)
            return 2
        after, error = _load_participants(args.after, labels)
        if error:
            print(error, file=sys.stderr)
            return 2
        try:
            diff = community_diff(before, after)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if args.json:
            sys.stdout.write(json.dumps(diff, indent=2) + "\n")
        else:
            sys.stdout.write(render_community_diff_text(diff))
        return 0
    if args.demo:
        participants = [
            ("Roommate A (dorm sample)",
             result_to_dict(demo_scan("dorm"))),
            ("Roommate B (IoT sample)",
             result_to_dict(demo_scan("iot"))),
            ("Roommate C (locked sample)",
             result_to_dict(demo_scan("locked"))),
        ]
    else:
        if len(args.exports) < 2:
            print("Community summary needs at least two students' "
                  "--json exports (or --demo).", file=sys.stderr)
            return 2
        labels, error = _parse_labels(args, (len(args.exports),))
        if error:
            print(error, file=sys.stderr)
            return 2
        participants, error = _load_participants(args.exports, labels)
        if error:
            print(error, file=sys.stderr)
            return 2
    try:
        summary = community_summary(participants)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if args.json:
        sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    else:
        sys.stdout.write(render_community_text(summary))
    return 0


def _cmd_explain(args):
    topic = lookup_topic(args.topic)
    if topic is None:
        print("DormShield does not have a card for '{}' yet.".format(args.topic),
              file=sys.stderr)
        print("Available topics: " + ", ".join(sorted(TOPICS)), file=sys.stderr)
        print("Try: python3 -m dormshield explain telnet", file=sys.stderr)
        return 2

    def block(heading, text):
        return heading + "\n" + textwrap.fill(
            text, width=76, initial_indent="  ", subsequent_indent="  ")

    print(topic.title)
    print("=" * len(topic.title))
    print()
    print(block("What it is:", topic.what))
    print()
    print(block("Why it matters on a dorm network:", topic.why_it_matters))
    print()
    print(block("What to do:", topic.what_to_do))
    return 0


def _cmd_fix_guide(args):
    guide = lookup_fix_guide(args.finding)
    if guide is None:
        print("DormShield does not have a fix guide for '{}' yet.".format(
            args.finding), file=sys.stderr)
        print("Available fix guides: " + ", ".join(available_fix_guides()),
              file=sys.stderr)
        print("Port numbers work too, e.g.: "
              "python3 -m dormshield fix-guide 2375", file=sys.stderr)
        print("For the plain-English card instead: "
              "python3 -m dormshield explain {}".format(args.finding),
              file=sys.stderr)
        return 2
    sys.stdout.write(render_fix_guide(guide, os_name=args.os))
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "verify":
        return _cmd_verify(args)
    if args.command == "community":
        return _cmd_community(args)
    if args.command == "explain":
        return _cmd_explain(args)
    if args.command == "fix-guide":
        return _cmd_fix_guide(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
