import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


class CLITests(unittest.TestCase):
	def test_resolve_command_forwards_path_and_allow_local(self):
		import main
		for argv, path, allow_local in (
			(["vera", "resolve", "out/report.json"], "out/report.json", "yes"),
			(["vera", "resolve", "out", "--allow-local", "no"], "out", "no"),
			(["vera", "resolve", "out", "--allow-local", "only"], "out", "only"),
		):
			with self.subTest(argv=argv), \
			     patch.object(sys, "argv", argv), \
			     patch.object(main, "resolve_unknown_scores") as resolve:
				self.assertEqual(main.main(), 0)
				resolve.assert_called_once_with(path, allow_local)

	def test_resolve_command_validates_arguments(self):
		import main
		for argv in (
			["vera", "resolve"],
			["vera", "resolve", "out", "--allow-local", "invalid"],
		):
			with self.subTest(argv=argv), patch.object(sys, "argv", argv):
				with self.assertRaises(SystemExit) as raised:
					main.main()
				self.assertEqual(raised.exception.code, 2)

	def test_resolve_command_returns_failure_when_resolution_fails(self):
		import main
		with patch.object(sys, "argv", ["vera", "resolve", "missing.json"]), \
		     patch.object(main, "resolve_unknown_scores", return_value=False):
			self.assertEqual(main.main(), 1)

	def test_all_parse_commands_and_aliases_are_forwarded(self):
		import main
		cases = (
			("inspect", ("i", "inspect")),
			("cve", ("cve",)),
			("compress", ("compress",)),
			("search", ("s", "search")),
		)
		for canonical, names in cases:
			for name in names:
				arguments = ["input", "--flag"]
				with self.subTest(direct=name), \
				     patch.object(sys, "argv", ["vera", name, *arguments]), \
				     patch.object(main, "run_script_command", return_value=0) as run:
					self.assertEqual(main.main(), 0)
					run.assert_called_once_with(
						"parse",
						[canonical, *arguments],
					)

	def test_all_parse_nested_commands_and_aliases_are_forwarded(self):
		import main
		cases = (
			("inspect", ("i", "inspect")),
			("cve", ("cve",)),
			("search", ("s", "search")),
			("compress", ("compress",)),
			("help", ("h", "help")),
		)
		for canonical, names in cases:
			for name in names:
				arguments = ["input", "--flag"]
				with self.subTest(nested=name), \
				     patch.object(sys, "argv", ["vera", "parse", name, *arguments]), \
				     patch.object(main, "run_script_command", return_value=0) as run:
					self.assertEqual(main.main(), 0)
					run.assert_called_once_with(
						"parse",
						[canonical, *arguments],
					)

	def test_all_analyse_commands_and_aliases_are_forwarded(self):
		import main
		cases = (
			("adb-maps", ("am", "adb-maps")),
			("adb-ps-search", ("aps", "adb-ps-search")),
			("adb-trace-server", ("ats", "adb-trace-server")),
			("adb-trace", ("at", "adb-trace")),
			("adb-log", ("al", "adb-log")),
			("adb-symbol", ("as", "adb-symbol")),
			("adb-import-exploits", ("aie", "adb-import-exploits")),
			("serve", ("serve",)),
			("search-callers", ("sc", "search-callers")),
			("search-symbol", ("sy", "search-symbol")),
			("changelog", ("c", "changelog")),
			("search-sxid", ("sx", "search-sxid")),
			("selinux", ("se", "selinux")),
			("users", ("users",)),
		)
		for canonical, names in cases:
			for name in names:
				arguments = ["input", "--flag"]
				with self.subTest(direct=name), \
				     patch.object(sys, "argv", ["vera", name, *arguments]), \
				     patch.object(main, "run_script_command", return_value=0) as run:
					self.assertEqual(main.main(), 0)
					run.assert_called_once_with(
						"analyse",
						[canonical, *arguments],
					)

	def test_all_analyse_nested_commands_and_aliases_are_forwarded(self):
		import main
		cases = (
			("adb-maps", ("am", "adb-maps")),
			("adb-ps-search", ("aps", "adb-ps-search")),
			("adb-trace-server", ("ats", "adb-trace-server")),
			("adb-trace", ("at", "adb-trace")),
			("adb-log", ("al", "adb-log")),
			("adb-symbol", ("as", "adb-symbol")),
			("adb-import-exploits", ("aie", "adb-import-exploits")),
			("serve", ("serve",)),
			("search-callers", ("sc", "search-callers")),
			("search-symbol", ("sy", "search-symbol")),
			("changelog", ("c", "changelog")),
			("search-sxid", ("sx", "search-sxid")),
			("selinux", ("se", "selinux")),
			("users", ("u", "users")),
			("help", ("h", "help")),
		)
		for canonical, names in cases:
			for name in names:
				arguments = ["input", "--flag"]
				with self.subTest(nested=name), \
				     patch.object(sys, "argv", ["vera", "analyse", name, *arguments]), \
				     patch.object(main, "run_script_command", return_value=0) as run:
					self.assertEqual(main.main(), 0)
					run.assert_called_once_with(
						"analyse",
						[canonical, *arguments],
					)

	def test_all_scanner_subcommands_are_forwarded(self):
		import main
		for scanner in ("osv", "cbt", "grype", "trivy"):
			with self.subTest(scanner=scanner), \
			     patch.object(sys, "argv", ["vera", "scan", scanner, "image-a", "image-b"]), \
			     patch.object(main, "run_script_command", return_value=0) as run:
				self.assertEqual(main.main(), 0)
				run.assert_called_once_with(
					"scan",
					[scanner, "image-a", "image-b"],
				)

	def test_top_level_update_help_aliases_and_shell_commands(self):
		import main
		for name in ("update", "u"):
			with self.subTest(update=name), \
			     patch.object(sys, "argv", ["vera", name]), \
			     patch.object(main, "update_vulnerability_databases", return_value=0) as update:
				self.assertEqual(main.main(), 0)
				update.assert_called_once_with()

		for name in ("help", "h"):
			with self.subTest(help=name), \
			     patch.object(sys, "argv", ["vera", name]), \
			     contextlib.redirect_stdout(io.StringIO()) as stdout:
				self.assertEqual(main.main(), 0)
				self.assertIn("Parse", stdout.getvalue())
				self.assertIn("Analyse", stdout.getvalue())
				self.assertIn("scan", stdout.getvalue())

		for command in ("run", "import-image"):
			with self.subTest(shell=command), \
			     patch.object(sys, "argv", ["vera", command, "file name", "--flag"]), \
			     patch.object(main, "run_script_command", return_value=7) as run:
				self.assertEqual(main.main(), 7)
				run.assert_called_once_with(command, ["file name", "--flag"])

	def test_direct_cve_id_aliases_are_forwarded(self):
		import main
		for cve_id in ("CVE-2024-1234", "ASB-A-266433089", "PUB-A-123"):
			with self.subTest(cve_id=cve_id), \
			     patch.object(sys, "argv", ["vera", cve_id, "description"]), \
			     patch.object(main, "run_script_command", return_value=0) as run:
				self.assertEqual(main.main(), 0)
				run.assert_called_once_with(
					"parse",
					["cve", cve_id, "description"],
				)

	def test_native_parse_and_analyse_arguments_are_forwarded_verbatim(self):
		import main
		cases = (
			("parse", "inspect", ["--all", "--sort=epss", "--filter-out=dos,stdlib", "ubuntu/22.04"]),
			("parse", "cve", ["CVE-2024-1234", "description"]),
			("parse", "search", ["openssl", "-i"]),
			("parse", "compress", ["report.json"]),
			("analyse", "adb-maps", ["123", "sqlite"]),
			("analyse", "adb-ps-search", ["sqlite"]),
			("analyse", "adb-trace-server", []),
			("analyse", "adb-trace", ["process-name", "sqlite"]),
			("analyse", "adb-log", ["trace.log"]),
			("analyse", "adb-symbol", ["'/system/lib/libc.so'", "sqlite"]),
			("analyse", "adb-import-exploits", []),
			("analyse", "serve", ["exploit"]),
			("analyse", "search-callers", ["/lib/libc.so", "sqlite", "--directory", "/usr/lib", "--depth", "2", "-a"]),
			("analyse", "search-symbol", ["sqlite3", "-e", "ubuntu:22.04"]),
			("analyse", "changelog", ["ubuntu:22.04", "openssl", "CVE-2024-1234"]),
			("analyse", "search-sxid", ["ubuntu:22.04"]),
			("analyse", "selinux", ["--help"]),
			("analyse", "users", ["--help"]),
		)
		for section, command, arguments in cases:
			with self.subTest(section=section, command=command), \
			     patch.object(sys, "argv", ["vera", section, command, *arguments]), \
			     patch.object(main, "run_script_command", return_value=0) as run:
				self.assertEqual(main.main(), 0)
				run.assert_called_once_with(
					section,
					[command, *arguments],
				)

	def test_update_refreshes_cvelist_and_android_databases(self):
		import main
		for argv in (["vera", "update"], ["vera", "u"]):
			with self.subTest(argv=argv), \
			     patch.object(sys, "argv", argv), \
			     patch.object(main, "revert_and_pull", return_value=True) as cve_update, \
			     patch.object(main, "update_android_vulnerabilities", return_value=True) as android_update:
				self.assertEqual(main.main(), 0)
				cve_update.assert_called_once_with(main.CVE_SUBMODULE_URL, main.CVE_SUBMODULE_PATH)
				android_update.assert_called_once_with(
					main.ANDROID_VULNERABILITY_URL,
					main.ANDROID_VULNERABILITY_ARCHIVE,
				)

	def test_ignore_opens_directory_and_editor(self):
		import main
		with tempfile.TemporaryDirectory() as directory:
			with patch.dict(os.environ, {"VERA_WORKSPACE": directory, "EDITOR": "nano"}, clear=False), \
			     patch.object(sys, "argv", ["vera", "ignore"]), \
			     patch.object(main.subprocess, "run", return_value=Mock(returncode=0)) as run:
				self.assertEqual(main.main(), 0)
				run.assert_called_once_with(["xdg-open", str(Path(directory) / "inspectignore")])

			with patch.dict(os.environ, {"VERA_WORKSPACE": directory, "EDITOR": "code --wait"}, clear=False), \
			     patch.object(sys, "argv", ["vera", "ignore", "custom.conf"]), \
			     patch.object(main.subprocess, "run", return_value=Mock(returncode=0)) as run:
				self.assertEqual(main.main(), 0)
				ignore_file = Path(directory) / "inspectignore" / "custom.conf"
				run.assert_called_once_with(["code", "--wait", str(ignore_file)])
				self.assertTrue(ignore_file.is_file())

	def test_positional_scanner_is_forwarded(self):
		import main
		with patch.object(sys, "argv", ["vera", "scan", "grype", "ubuntu:22.04"]), \
		     patch.object(main.subprocess, "run", return_value=Mock(returncode=0)) as run:
			self.assertEqual(main.main(), 0)
			run.assert_called_once_with(
				["bash", str(Path(main.__file__).resolve().parent / "scan.sh"), "grype", "ubuntu:22.04"],
				env={**os.environ, "VERA_WORKSPACE": str(Path.home() / ".vera")},
			)

	def test_script_commands_preserve_configured_workspace(self):
		import main
		with tempfile.TemporaryDirectory() as directory, \
		     patch.dict(os.environ, {"VERA_WORKSPACE": directory}), \
		     patch.object(sys, "argv", ["vera", "scan", "grype"]), \
		     patch.object(main.subprocess, "run", return_value=Mock(returncode=0)) as run:
			self.assertEqual(main.main(), 0)
			expected_env = os.environ.copy()
			run.assert_called_once_with(
				["bash", str(Path(main.__file__).resolve().parent / "scan.sh"), "grype"],
				env=expected_env,
			)

	def test_parse_and_analyse_commands_are_forwarded(self):
		import main
		cases = (
			(["vera", "inspect", "--all", "ubuntu/22.04"], "parse", ["inspect", "--all", "ubuntu/22.04"]),
			(["vera", "search-symbol", "sqlite3", "-e"], "analyse", ["search-symbol", "sqlite3", "-e"]),
			(["vera", "parse", "inspect", "--all", "ubuntu/22.04"], "parse", ["inspect", "--all", "ubuntu/22.04"]),
			(["vera", "parse", "cve", "CVE-2024-1234", "description"], "parse", ["cve", "CVE-2024-1234", "description"]),
			(["vera", "parse", "search", "openssl"], "parse", ["search", "openssl"]),
			(["vera", "analyse", "search-symbol", "sqlite3", "-e"], "analyse", ["search-symbol", "sqlite3", "-e"]),
			(["vera", "analyse", "changelog", "ubuntu:22.04", "openssl", "CVE-2024-1234"], "analyse", ["changelog", "ubuntu:22.04", "openssl", "CVE-2024-1234"]),
			(["vera", "analyse", "adb-maps", "123", "sqlite"], "analyse", ["adb-maps", "123", "sqlite"]),
			(["vera", "analyse", "adb-ps-search", "sqlite"], "analyse", ["adb-ps-search", "sqlite"]),
			(["vera", "analyse", "adb-trace-server"], "analyse", ["adb-trace-server"]),
			(["vera", "analyse", "search-sxid", "ubuntu:22.04"], "analyse", ["search-sxid", "ubuntu:22.04"]),
			(["vera", "analyse", "selinux"], "analyse", ["selinux"]),
			(["vera", "analyse", "users"], "analyse", ["users"]),
		)
		for argv, script_name, script_arguments in cases:
			with self.subTest(argv=argv), patch.object(sys, "argv", argv), \
			     patch.object(main.subprocess, "run", return_value=Mock(returncode=0)) as run:
				self.assertEqual(main.main(), 0)
				expected_script = str(Path(main.__file__).resolve().parent / f"{script_name}.sh")
				expected_args = ["bash", expected_script, *script_arguments]
				run.assert_called_once_with(
					expected_args,
					env={**os.environ, "VERA_WORKSPACE": str(Path.home() / ".vera")},
				)

	def test_docker_scanner_option_is_disabled(self):
		import main
		for argv in (
			["vera", "formatted"],
			["vera", "f"],
			["vera", "minify"],
			["vera", "m"],
			["vera", "table"],
			["vera", "t"],
			["vera", "cpe"],
			["vera", "cpe-versions"],
			["vera", "cpev"],
			["vera", "parse", "formatted"],
			["vera", "parse", "f"],
			["vera", "parse", "minify"],
			["vera", "parse", "m"],
			["vera", "parse", "table"],
			["vera", "parse", "t"],
			["vera", "parse", "cpe"],
			["vera", "parse", "cpe-versions"],
			["vera", "parse", "cpev"],
			["vera", "grype", "ubuntu:22.04"],
			["vera", "--help"],
			["vera", "-h"],
			["vera", "--update"],
			["vera", "-u"],
			["vera", "-d", "os", "ubuntu:22.04"],
			["vera", "--docker", "os", "ubuntu:22.04"],
			["vera", "--pip", "yes", "ubuntu:22.04"],
			["vera", "--upgrade", "RAW", "ubuntu:22.04"],
			["vera", "-p", "openssl=3.0.0"],
			["vera", "--pkg", "openssl=3.0.0"],
			["vera", "-s", "openssl=3.0.0"],
			["vera", "--strict", "openssl=3.0.0"],
			["vera", "-y", "2024", "openssl=3.0.0"],
			["vera", "--year", "2024", "openssl=3.0.0"],
			["vera", "--format-only"],
			["vera", "--depth", "2", "openssl=3.0.0"],
			["vera", "-k", "openssl=3.0.0"],
			["vera", "--keep-spaces", "openssl=3.0.0"],
			["vera", "-t"],
			["vera", "--test"],
			["vera", "-o", "out.json", "openssl=3.0.0"],
			["vera", "--out", "out.json", "openssl=3.0.0"],
			["vera", "--resolve", "/tmp"],
			["vera", "--allow-local", "yes"],
		):
			with self.subTest(argv=argv), patch.object(sys, "argv", argv):
				with self.assertRaises(SystemExit) as raised:
					main.main()
				self.assertEqual(raised.exception.code, 2)

	def test_main_help_exits_cleanly(self):
		import main
		for argv in (["vera", "help"], ["vera", "h"]):
			with self.subTest(argv=argv), \
			     patch.object(sys, "argv", argv), \
			     contextlib.redirect_stdout(io.StringIO()) as stdout:
				self.assertEqual(main.main(), 0)
			self.assertIn("inspect", stdout.getvalue())
			self.assertIn("search-symbol", stdout.getvalue())
			self.assertIn("scan", stdout.getvalue())

	def test_main_requires_source(self):
		import main
		with patch.object(sys, "argv", ["vera"]):
			with self.assertRaises(SystemExit) as raised:
				main.main()
		self.assertEqual(raised.exception.code, 2)

	def test_script_commands_forward_arguments_and_exit_status(self):
		import main
		root = Path(main.__file__).resolve().parent
		for command in main.SHELL_COMMANDS:
			with self.subTest(command=command), \
			     patch.object(sys, "argv", ["vera", command, "file name", "--flag"]), \
			     patch.object(main.subprocess, "run", return_value=Mock(returncode=7)) as run:
				self.assertEqual(main.main(), 7)
				run.assert_called_once_with(
					["bash", str(root / f"{command}.sh"), "file name", "--flag"],
					env={**os.environ, "VERA_WORKSPACE": str(Path.home() / ".vera")},
				)

	def test_installed_script_location_and_missing_script(self):
		import main
		with tempfile.TemporaryDirectory() as directory:
			root = Path(directory)
			script = root / "share" / "vera" / "scan.sh"
			script.parent.mkdir(parents=True)
			script.touch()
			with patch.object(main, "__file__", str(root / "site" / "main.py")), \
			     patch.object(main.sysconfig, "get_path", return_value=str(root)), \
			     patch.object(sys, "argv", ["vera", "scan", "grype"]), \
			     patch.object(main.subprocess, "run", return_value=Mock(returncode=0)) as run:
				self.assertEqual(main.main(), 0)
				run.assert_called_once_with(
					["bash", str(script), "grype"],
					env={**os.environ, "VERA_WORKSPACE": str(Path.home() / ".vera")},
				)
				script.unlink()
				with contextlib.redirect_stderr(io.StringIO()) as stderr:
					self.assertEqual(main.main(), 1)
				self.assertIn("script not found", stderr.getvalue())

	def test_subprocess_start_failure_is_reported(self):
		import main
		with patch.object(sys, "argv", ["vera", "parse", "inspect", "--help"]), \
		     patch.object(main.subprocess, "run", side_effect=OSError("bash unavailable")), \
		     contextlib.redirect_stderr(io.StringIO()) as stderr:
			self.assertEqual(main.main(), 1)
		self.assertIn("bash unavailable", stderr.getvalue())

	def test_installed_run_uses_working_directory_exploit_folder(self):
		import main
		with tempfile.TemporaryDirectory() as directory:
			root = Path(directory)
			script = root / "installed" / "run.sh"
			script.parent.mkdir()
			shutil.copy(Path(main.__file__).resolve().parent / "run.sh", script)
			bin_dir = root / "bin"
			bin_dir.mkdir()
			docker = bin_dir / "docker"
			docker.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$DOCKER_ARGS"\n')
			docker.chmod(0o755)
			args_file = root / "docker-args"
			env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
			           DOCKER_ARGS=str(args_file), VERA_WORKSPACE=str(root / "work"))
			command = ["bash", str(script), "image", "bash"]
			result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True)
			self.assertEqual(result.returncode, 0, result.stderr)
			self.assertIn(f"{root}/work/exploit:/exploit:rw", args_file.read_text().splitlines())

	def test_parse_search_uses_workspace_database(self):
		import main
		with tempfile.TemporaryDirectory() as directory:
			root = Path(directory)
			script = root / "installed" / "parse.sh"
			script.parent.mkdir()
			(script.parent / "src" / "parser").mkdir(parents=True)
			shutil.copy(Path(main.__file__).resolve().parent / "parse.sh", script)
			database = root / "work" / "cvelistV5" / "cves"
			database.mkdir(parents=True)
			(database / "example.json").write_text("unique-test-product\n")
			env = dict(os.environ, VERA_WORKSPACE=str(root / "work"))
			env.pop("CVELIST_DIRECTORY", None)
			result = subprocess.run(
				["bash", str(script), "search", "unique-test-product"],
				cwd=root, env=env, capture_output=True, text=True,
			)
			self.assertEqual(result.returncode, 0, result.stderr)
			self.assertIn("unique-test-product", result.stdout)
