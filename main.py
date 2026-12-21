#!/usr/bin/env python3
################################################################################
# @file      main.py
# @brief     
# @date      Mo Jul 2025
# @author    Dimitri Simon
# 
# PROJECT:   CVE checker
# 
# MODIFIED:  Tue Jul 08 2025
# BY:        Dimitri Simon
# 
# Copyright (c) 2025 Dimitri Simon
# 
################################################################################

import os
import argparse
import argcomplete
import traceback
import shlex
from dask import compute
import json
import subprocess
import sys
import sysconfig
from pathlib import Path

from src import *


SHELL_COMMANDS = ("run", "import-image")
PARSE_DIRECT_COMMANDS = (
	"inspect", "i",
	"cve",
	"compress",
	"search", "s",
)
PARSE_ALIASES = {
	"i": "inspect",
	"s": "search",
}
ANALYSE_DIRECT_COMMANDS = (
	"adb-maps", "am",
	"adb-ps-search", "aps",
	"adb-trace-server", "ats",
	"adb-trace", "at",
	"adb-log", "al",
	"adb-symbol", "as",
	"adb-import-exploits", "aie",
	"serve",
	"search-callers", "sc",
	"search-symbol", "sy",
	"changelog", "c",
	"search-sxid", "sx",
	"selinux", "se",
	"users", "u",
)
ANALYSE_ALIASES = {
	"am": "adb-maps",
	"aps": "adb-ps-search",
	"ats": "adb-trace-server",
	"at": "adb-trace",
	"al": "adb-log",
	"as": "adb-symbol",
	"aie": "adb-import-exploits",
	"sc": "search-callers",
	"sy": "search-symbol",
	"c": "changelog",
	"sx": "search-sxid",
	"se": "selinux",
	"u": "users",
}


def run_script_command(command: str, arguments: list[str]) -> int:
	script_name = f"{command}.sh"
	script = Path(__file__).resolve().parent / script_name
	if not script.is_file():
		script = Path(sysconfig.get_path("data")) / "share" / "vera" / script_name
	if not script.is_file():
		print(f"Error: script not found: {script}", file=sys.stderr)
		return 1
	try:
		environment = os.environ.copy()
		environment.setdefault("VERA_WORKSPACE", str(Path.home() / ".vera"))
		return subprocess.run(
			["bash", str(script), *arguments],
			env=environment,
		).returncode
	except OSError as error:
		print(f"Error running {script_name}: {error}", file=sys.stderr)
		return 1


def update_vulnerability_databases() -> int:
	cve_success = revert_and_pull(CVE_SUBMODULE_URL, CVE_SUBMODULE_PATH)
	android_success = update_android_vulnerabilities(
		ANDROID_VULNERABILITY_URL,
		ANDROID_VULNERABILITY_ARCHIVE,
	)
	if cve_success:
		pass
	if not cve_success or not android_success:
		return 1
	return 0


def open_ignore_directory(file_name: str | None = None) -> int:
	ignore_dir = Path(resolve_vera_workspace()) / "inspectignore"
	ignore_dir.mkdir(parents=True, exist_ok=True)
	target = ignore_dir
	if file_name:
		target = (ignore_dir / file_name).resolve()
		try:
			target.relative_to(ignore_dir.resolve())
		except ValueError:
			print("Error: ignore files must remain inside the inspectignore directory", file=sys.stderr)
			return 1
		target.parent.mkdir(parents=True, exist_ok=True)
		target.touch(exist_ok=True)

		editor = os.getenv("EDITOR") or os.getenv("VISUAL")
		if not editor:
			print(f"Error: set EDITOR or VISUAL to edit {target}", file=sys.stderr)
			return 1
		try:
			return subprocess.run([*shlex.split(editor), str(target)]).returncode
		except OSError as error:
			print(f"Error opening {target}: {error}", file=sys.stderr)
			return 1

	try:
		if sys.platform == "darwin":
			return subprocess.run(["open", str(target)]).returncode
		if os.name == "nt":
			return subprocess.run(["explorer", str(target)]).returncode
		return subprocess.run(["xdg-open", str(target)]).returncode
	except OSError as error:
		print(f"Error opening {target}: {error}", file=sys.stderr)
		return 1


def main():
	if len(sys.argv) > 1 and sys.argv[1] in ("update", "u"):
		return update_vulnerability_databases()

	if len(sys.argv) > 1 and sys.argv[1] in ("ignore",):
		return open_ignore_directory(sys.argv[2] if len(sys.argv) > 2 else None)

	if len(sys.argv) > 1 and sys.argv[1] in PARSE_DIRECT_COMMANDS:
		command = PARSE_ALIASES.get(sys.argv[1], sys.argv[1])
		return run_script_command("parse", [command, *sys.argv[2:]])

	if len(sys.argv) > 1 and sys.argv[1] in ANALYSE_DIRECT_COMMANDS:
		command = ANALYSE_ALIASES.get(sys.argv[1], sys.argv[1])
		return run_script_command("analyse", [command, *sys.argv[2:]])

	if len(sys.argv) > 1 and sys.argv[1].startswith(("CVE-", "ASB-", "PUB-")):
		return run_script_command("parse", ["cve", *sys.argv[1:]])

	CVE_YEARS = get_cve_years(f"{CVELIST_DIRECTORY}/cves")
	if len(CVE_YEARS) == 0:
		from datetime import datetime
		wprint("No CVE directory")
		CVE_YEARS = [1999, datetime.now().year]
	assert IMPERFECT_MATCH_VERSION_MARGIN, "IMPERFECT_MATCH_VERSION_MARGIN is undefined. Expected a number between ] 0 ; 1 ["
	assert IMPERFECT_MATCH_VERSION_MARGIN > 0 and IMPERFECT_MATCH_VERSION_MARGIN < 1, \
		f"IMPERFECT_MATCH_VERSION_MARGIN invalid value {IMPERFECT_MATCH_VERSION_MARGIN}. Expected a number between ] 0 ; 1 ["

	def check_year(value):
		if hasattr(parser, '_skip_year_validation'):
			return int(value)
		value = int(value)
		if value < CVE_YEARS[0] or value > CVE_YEARS[-1]:
			raise argparse.ArgumentTypeError(f"{value} is invalid. Expect a number between {CVE_YEARS[0]} and {CVE_YEARS[-1]}")
		return value
	def check_pkg(value):
		parts = list(filter(None, value.split("=")))
		if len(parts) != 2:
			raise argparse.ArgumentTypeError ("Invalid line: " + value)
		pkg = parts[0].strip()
		version = parts[1].strip()
		if not pkg:
			raise argparse.ArgumentTypeError (f"Invalid package name: {pkg}")
		elif not version:
			raise argparse.ArgumentTypeError (f"Invalid version '{version}' of package '{pkg}'")
		return value
	def check_depth(value):
		value = int(value)
		if value < 0:
			raise argparse.ArgumentTypeError(f"{value} is invalid. Expect a positive number. 0 means limitless")
		return value

	def set_update_flag(option, opt_str, value, parser):
		global UPDATE_FLAG
		UPDATE_FLAG = True
		setattr(parser.values, option.dest, True)

	parser = argparse.ArgumentParser(
		usage=argparse.SUPPRESS,
		description="\x1b[4mUsage:\x1b[0m \x1b[36m%(prog)s\x1b[0m COMMAND [ARGUMENTS]...",
		formatter_class=argparse.RawTextHelpFormatter,
		add_help=False,
		epilog="""\x1b[1;4;36mParse\x1b[0m:
  inspect, cve, search, compress

\x1b[1;4;36mWorkspace\x1b[0m:
  ignore

\x1b[1;4;36mAnalyse\x1b[0m:
  adb-maps, adb-ps-search, adb-trace, search-callers, search-symbol,
  changelog, search-sxid, selinux, users

\x1b[1;4;36mScan\x1b[0m:
  scan {osv,cbt,grype,trivy} [SOURCE...]""",
	)
	commands = parser.add_subparsers(
		title="\x1b[4;36mCommands\x1b[0m",
		dest="COMMAND",
		metavar="COMMAND",
	)

	update_parser = commands.add_parser(
		"update",
		aliases=("u",),
		help="Update the CVE List V5 and Android vulnerability databases",
		add_help=False,
	)
	update_parser.set_defaults(COMMAND_ACTION="update")

	ignore_parser = commands.add_parser(
		"ignore",
		help="Open or edit the inspection ignore directory",
		add_help=False,
	)
	ignore_parser.add_argument("file", nargs="?", help="Ignore file to edit")

	help_parser = commands.add_parser(
		"help",
		aliases=("h",),
		help="Show this help message",
		add_help=False,
	)
	help_parser.set_defaults(COMMAND_ACTION="help")

	resolve_parser = commands.add_parser(
		"resolve",
		help="Resolve unknown CVSS, EPSS, percentile, and KEV scores",
		add_help=False,
	)
	resolve_parser.add_argument(
		"PATH",
		help="JSON file or directory to resolve",
	)
	resolve_parser.add_argument(
		"--allow-local",
		type=str.lower,
		choices=("yes", "no", "only"),
		default="yes",
		dest="ALLOW_LOCAL",
		help="Local and remote lookup policy: yes, no, or only",
	)
	resolve_parser.set_defaults(COMMAND_ACTION="resolve")

	parse_parser = commands.add_parser("parse", help="Parse reports and CVE data", add_help=False)
	parse_commands = parse_parser.add_subparsers(
		title="\x1b[4;36mParse\x1b[0m",
		dest="PARSE_COMMAND",
		metavar="COMMAND",
	)

	def add_parse_command(name, help_text, aliases=()):
		command = parse_commands.add_parser(name, aliases=aliases, help=help_text, add_help=False)
		command.add_argument("arguments", nargs=argparse.REMAINDER)
		command.set_defaults(PARSE_COMMAND_NAME=name)
		return command

	add_parse_command("inspect", "Inspect a parsed report", aliases=("i",))
	add_parse_command("cve", "Show CVE details")
	add_parse_command("search", "Search the CVE list", aliases=("s",))
	add_parse_command("compress", "Compress report JSON")
	add_parse_command("help", "Show Parse help", aliases=("h",))

	analyse_parser = commands.add_parser("analyse", help="Analyse binaries and devices", add_help=False)
	analyse_commands = analyse_parser.add_subparsers(
		title="\x1b[4;36mAnalyse\x1b[0m",
		dest="ANALYSE_COMMAND",
		metavar="COMMAND",
	)

	def add_analyse_command(name, help_text, aliases=()):
		command = analyse_commands.add_parser(name, aliases=aliases, help=help_text, add_help=False)
		command.add_argument("arguments", nargs=argparse.REMAINDER)
		command.set_defaults(ANALYSE_COMMAND_NAME=name)
		return command

	add_analyse_command("adb-maps", "Search Android process maps", aliases=("am",))
	add_analyse_command("adb-ps-search", "Search Android processes", aliases=("aps",))
	add_analyse_command("adb-trace-server", "Start the Android trace server", aliases=("ats",))
	add_analyse_command("adb-trace", "Trace Android process calls", aliases=("at",))
	add_analyse_command("adb-log", "Extract an Android trace log", aliases=("al",))
	add_analyse_command("adb-symbol", "Inspect an Android binary", aliases=("as",))
	add_analyse_command("adb-import-exploits", "Import exploits onto Android", aliases=("aie",))
	add_analyse_command("serve", "Serve an exploit directory")
	add_analyse_command("search-callers", "Search functions that call a target", aliases=("sc",))
	add_analyse_command("search-symbol", "Search which library defines a symbol", aliases=("sy",))
	add_analyse_command("changelog", "Check package changelogs for CVEs", aliases=("c",))
	add_analyse_command("search-sxid", "Search SUID/SGID files", aliases=("sx",))
	add_analyse_command("selinux", "View SELinux configuration", aliases=("se",))
	add_analyse_command("users", "List users", aliases=("u",))
	add_analyse_command("help", "Show Analyse help", aliases=("h",))

	scan_parser = commands.add_parser("scan", help="Scan with an external scanner", add_help=False)
	scan_commands = scan_parser.add_subparsers(
		title="\x1b[4;36mScanners\x1b[0m",
		dest="SCANNER",
		metavar="SCANNER",
	)
	for scanner in ("osv", "cbt", "grype", "trivy"):
		scanner_parser = scan_commands.add_parser(scanner, help=f"Scan with {scanner}")
		scanner_parser.add_argument("SOURCE", nargs="*", help="Images or sources to scan")

	shell_command_help = {
		"run": "Run container with mounted exploits",
		"import-image": "Import a disk image (VMDK, RAW, QCOW2, IMG) (eventually uncompress ZIP, TAR, GZ, XZ)",
	}
	for shell_command, help_text in shell_command_help.items():
		shell_parser = commands.add_parser(shell_command, help=help_text, add_help=False)
		shell_parser.add_argument("arguments", nargs=argparse.REMAINDER)
		shell_parser.set_defaults(SCRIPT=shell_command)

	argcomplete.autocomplete(parser)
	raw_tail = sys.argv[2:]
	args, unknown = parser.parse_known_args()
	if hasattr(args, "arguments"):
		args.arguments.extend(unknown)

	# print(args)
 
	try:
		# if args.REVIEW_CHANGELOG is not None:
		# 	review_changelogs(args.REVIEW_CHANGELOG)
		# 	return 0

		if getattr(args, "COMMAND_ACTION", None) == "help":
			parser.print_help()
			return 0

		if getattr(args, "COMMAND_ACTION", None) == "update":
			return update_vulnerability_databases()

		if getattr(args, "COMMAND_ACTION", None) == "resolve":
			result = resolve_unknown_scores(args.PATH, args.ALLOW_LOCAL)
			return 0 if result is not False else 1

		if args.COMMAND == "scan" and args.SCANNER:
			return run_script_command("scan", [args.SCANNER, *args.SOURCE])

		if args.COMMAND == "parse" and hasattr(args, "PARSE_COMMAND_NAME"):
			return run_script_command("parse", [args.PARSE_COMMAND_NAME, *sys.argv[3:]])

		if args.COMMAND == "analyse" and hasattr(args, "ANALYSE_COMMAND_NAME"):
			return run_script_command("analyse", [args.ANALYSE_COMMAND_NAME, *sys.argv[3:]])

		if args.COMMAND in ("run", "import-image"):
			return run_script_command(args.COMMAND, sys.argv[2:])

		parser.error("You must provide a command.")
   
	except KeyboardInterrupt:
		pass
	except Exception as e:
		traceback.print_exception(type(e), e, e.__traceback__)
		return 1

if __name__ == "__main__":
	sys.exit(main())
