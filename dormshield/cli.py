"""DormShield command-line interface.

Two commands:
  scan     audit your own computer, router, and DNS settings
  explain  plain-English cards about common network topics

DormShield only ever checks your own machine and your own gateway.
It never scans other people's devices - that boundary is built into
the design, not a prompt you can click past.
"""

import argparse
import os
import sys
import textwrap

from . import __version__
from .checks import run_scan
from .demo import demo_scan
from .knowledge import TOPICS, lookup_topic
from .report import render_html, render_json, render_terminal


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
            "  python3 -m dormshield scan --html report.html\n"
            "  python3 -m dormshield explain telnet  learn what Telnet is\n"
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
        "--demo", action="store_true",
        help="run against a clearly-labelled SAMPLE dorm scenario instead "
             "of this machine (great for seeing what findings look like)",
    )
    scan.add_argument(
        "--html", metavar="PATH",
        help="also write a self-contained HTML report to PATH",
    )
    scan.add_argument(
        "--json", action="store_true",
        help="print machine-readable JSON instead of the text report",
    )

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

    return parser


def _cmd_scan(args):
    result = demo_scan() if args.demo else run_scan()

    if args.html:
        try:
            with open(args.html, "w", encoding="utf-8") as fh:
                fh.write(render_html(result))
        except OSError as exc:
            print("Could not write HTML report to {}: {}".format(
                args.html, exc.strerror or exc), file=sys.stderr)
            return 1

    if args.json:
        sys.stdout.write(render_json(result))
        if args.html:
            print("HTML report written to {}".format(args.html), file=sys.stderr)
    else:
        use_color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        sys.stdout.write(render_terminal(result, color=use_color))
        if args.html:
            print("HTML report written to {}".format(args.html))
    # Findings are information, not errors: a completed scan exits 0.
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


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "explain":
        return _cmd_explain(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
