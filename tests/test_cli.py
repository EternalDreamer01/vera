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
	def test_main_help_exits_cleanly(self):
		import main
		with patch.object(sys, "argv", ["vera", "--help"]):
			with self.assertRaises(SystemExit) as raised:
				main.main()
		self.assertEqual(raised.exception.code, 0)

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
					env={**os.environ, "VERA_WORKSPACE": os.getcwd()},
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
					env={**os.environ, "VERA_WORKSPACE": os.getcwd()},
				)
				script.unlink()
				with contextlib.redirect_stderr(io.StringIO()) as stderr:
					self.assertEqual(main.main(), 1)
				self.assertIn("script not found", stderr.getvalue())

	def test_subprocess_start_failure_is_reported(self):
		import main
		with patch.object(sys, "argv", ["vera", "parse", "help"]), \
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
			           DOCKER_ARGS=str(args_file))
			command = ["bash", str(script), "image", "bash"]
			result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True)
			self.assertNotEqual(result.returncode, 0)
			self.assertIn("exploit directory not found", result.stderr)
			self.assertFalse(args_file.exists())
			(root / "exploit").mkdir()
			result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True)
			self.assertEqual(result.returncode, 0, result.stderr)
			self.assertIn(f"{root}/exploit:/exploit:rw", args_file.read_text().splitlines())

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
