"""Interactive menu mode: big-banner, numbered-menu interface.

Launched when the tool is run with no target argument. The menu is a
front-end only — every option runs the same audit engine as the CLI,
with a different module preset.
"""

from __future__ import annotations

from http_auditor_ultra._version import __version__
from http_auditor_ultra.client import AuditClient
from http_auditor_ultra.config import AuditConfig
from http_auditor_ultra.reporter import build_report, format_console

RED = "\033[1;91m"
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
DIM = "\033[90m"
BOLD = "\033[1m"
RESET = "\033[0m"

BANNER = r"""
██╗  ██╗████████╗████████╗██████╗      █████╗ ██╗   ██╗██████╗ ██╗████████╗ ██████╗ ██████╗
██║  ██║╚══██╔══╝╚══██╔══╝██╔══██╗    ██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝██╔═══██╗██╔══██╗
███████║   ██║      ██║   ██████╔╝    ███████║██║   ██║██║  ██║██║   ██║   ██║   ██║██████╔╝
██╔══██║   ██║      ██║   ██╔═══╝     ██╔══██║██║   ██║██║  ██║██║   ██║   ██║   ██║██╔══██╗
██║  ██║   ██║      ██║   ██║         ██║  ██║╚██████╔╝██████╔╝██║   ██║   ╚██████╔╝██║  ██║
╚═╝  ╚═╝   ╚═╝      ╚═╝   ╚═╝         ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝
"""

MENU: list[tuple[str, str]] = [
    ("1", "Full Audit"),
    ("2", "Quick Audit (fast — headers & cookies)"),
    ("3", "Audit + CORS Test"),
    ("4", "Audit + CVE Check"),
    ("5", "Deep Scan (CORS + CVE + Subdomains + Ports + Paths)"),
    ("6", "Audit Multiple Targets (from file)"),
    ("7", "About"),
    ("0", "Exit"),
]

_PRESETS: dict[str, dict] = {
    "1": {},
    "2": {"tls_enabled": False, "fingerprint_enabled": False},
    "3": {"cors_enabled": True},
    "4": {"cve_enabled": True},
    "5": {
        "cors_enabled": True,
        "cve_enabled": True,
        "subdomain_enum_enabled": True,
        "port_scan_enabled": True,
        "path_discovery_enabled": True,
    },
    "6": {},
}


def print_banner() -> None:
    print(RED + BANNER + RESET)
    print(f"{BOLD}  HTTP AUDITOR ULTRA{RESET}  {DIM}v{__version__}{RESET}")
    print(f"  Coded by {CYAN}Juraij Sadaqat{RESET}")
    print(f"  github: {CYAN}https://github.com/juraijmughal378-png/"
          f"http-auditor-ultra{RESET}")
    print(f"  {DIM}For authorised security assessments only.{RESET}")
    print()


def print_menu() -> None:
    print(f"{BOLD}  Select an option:{RESET}")
    left = MENU[:4]
    right = MENU[4:]
    for (lk, lv), (rk, rv) in zip(left, right):
        print(f"  {CYAN}[{lk}]{RESET} {lv:<46} {CYAN}[{rk}]{RESET} {rv}")
    print()


def _ask(prompt: str) -> str:
    return input(f"{YELLOW}{prompt}{RESET}").strip()


async def _run_audit(audit_fn, targets: list[str], overrides: dict) -> None:
    config = AuditConfig()
    if overrides:
        config.apply_overrides(**overrides)
    entries = []
    async with AuditClient(config) as client:
        for raw in targets:
            print(f"\n{DIM}Auditing {raw} ...{RESET}")
            try:
                entries.append(await audit_fn(raw, config, client))
            except Exception as exc:  # one bad target must not kill the menu
                print(f"{RED}Audit failed for {raw}: {exc}{RESET}")
    if entries:
        print()
        print(format_console(build_report(entries), color=True))


async def run_menu(audit_fn) -> int:
    """Run the interactive menu loop. *audit_fn* is cli.audit_target."""
    print_banner()
    while True:
        print_menu()
        try:
            choice = _ask("Enter your choice: ")
        except (EOFError, KeyboardInterrupt):
            print("\nBye.")
            return 0
        if choice == "0":
            print("Bye.")
            return 0
        if choice == "7":
            print(f"\n{BOLD}HTTP Auditor Ultra v{__version__}{RESET} — "
                  "advanced HTTP security auditing: headers & CSP scoring, "
                  "cookies, TLS, DNS & email security, CORS, CVE matching "
                  "(OSV + CISA KEV), subdomain/port/path discovery, SARIF "
                  "reports and scan diffing.")
            print("Use it only on systems you own or are authorised to test.")
        elif choice in _PRESETS:
            try:
                if choice == "6":
                    path = _ask("Path to file with one URL per line: ")
                    from pathlib import Path
                    targets = [
                        line.strip() for line in
                        Path(path).read_text(encoding="utf-8").splitlines()
                        if line.strip() and not line.strip().startswith("#")
                    ]
                    if not targets:
                        print(f"{RED}No targets found in that file.{RESET}")
                        targets = []
                else:
                    target = _ask("Enter target URL (e.g. example.com): ")
                    targets = [target] if target else []
            except (EOFError, KeyboardInterrupt):
                print("\nBye.")
                return 0
            if targets:
                await _run_audit(audit_fn, targets, _PRESETS[choice])
        else:
            print(f"{RED}Invalid choice — pick a number from the menu.{RESET}")
        try:
            input(f"\n{DIM}Press Enter to return to the menu...{RESET}")
        except (EOFError, KeyboardInterrupt):
            print("\nBye.")
            return 0
