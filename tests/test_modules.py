import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
import zipfile
from unittest.mock import ANY, Mock, patch

from src.docker import container_exec_run, determine_pkg_mngr, pip_audit
from src.resolve import resolve_unknown_scores
from src.source.file import process_csv
from src.utils import revert_and_pull, update_android_vulnerabilities


class VulnerabilityUpdateTests(unittest.TestCase):
	def test_revert_and_pull_existing_cvelist_repository(self):
		repo = Mock()
		with tempfile.TemporaryDirectory() as directory, \
		     patch("src.utils.os.path.exists", return_value=True), \
		     patch("src.utils.git.Repo", return_value=repo):
			self.assertTrue(revert_and_pull(
				"https://github.com/CVEProject/cvelistV5.git",
				directory,
			))
		repo.remotes.origin.fetch.assert_called_once_with("main", progress=ANY)
		self.assertEqual(repo.git.reset.call_count, 2)
		repo.git.clean.assert_called_once_with("-fd", "cves")

	def test_update_android_vulnerabilities_download(self):
		buffer = io.BytesIO()
		with zipfile.ZipFile(buffer, "w") as archive:
			archive.writestr("ASB-A-123.json", '{"aliases":["CVE-2024-1234"]}')
		response = Mock()
		response.raise_for_status.return_value = None
		response.iter_content.return_value = [buffer.getvalue()]

		with tempfile.TemporaryDirectory() as directory:
			archive_path = os.path.join(directory, "android.zip")
			with patch("src.utils.requests.get", return_value=response):
				self.assertTrue(update_android_vulnerabilities(
					"https://storage.googleapis.com/osv-vulnerabilities/Android/all.zip",
					archive_path,
				))
			with zipfile.ZipFile(archive_path, "r") as downloaded:
				self.assertIn("ASB-A-123.json", downloaded.namelist())


class DockerTests(unittest.TestCase):
	def test_determine_package_manager(self):
		container = Mock()
		container.exec_run.side_effect = [(1, b""), (0, b"")]
		result = determine_pkg_mngr(container)
		self.assertEqual(result[0], 6)

	def test_container_exec_success_and_failure(self):
		container = Mock()
		container.exec_run.return_value = (0, b"ok")
		self.assertEqual(container_exec_run(container, "echo ok"), b"ok")
		container.exec_run.return_value = (2, b"failed")
		with self.assertRaisesRegex(Exception, "exited with status 2"):
			container_exec_run(container, "false")

	def test_container_exec_list(self):
		container = Mock()
		container.exec_run.side_effect = [(0, b"first"), (0, b"last")]
		self.assertEqual(container_exec_run(container, ["true", "true"]), b"last")

	def test_pip_audit_basic(self):
		container = Mock()
		container.exec_run.return_value = (0, b"Python 3.11.0")
		output = json.dumps({"dependencies": []})
		with patch("src.docker.container_exec_run") as runner:
			runner.side_effect = [b"", b"", ("\n" + output + "\n").encode()]
			result = pip_audit(container, "apt-get update", "apt-get install python3", "3.11")
		self.assertEqual(result, [])


class SourceTests(unittest.TestCase):
	def test_process_csv_writes_results(self):
		with tempfile.TemporaryDirectory() as directory:
			input_path = os.path.join(directory, "packages.csv")
			output_path = os.path.join(directory, "result.json")
			with open(input_path, "w", encoding="utf-8") as file:
				file.write("openssl=3.0.0\nignored\n")
			with patch("src.source.file.make_tasks", return_value=[]), \
			     patch("src.source.file.compute", return_value=[]):
				process_csv(input_path, "test", output_path, False, 0)
			with open(output_path, "r", encoding="utf-8") as file:
				self.assertEqual(json.load(file), [])


class ResolveTests(unittest.TestCase):
	def test_resolve_missing_directory_returns(self):
		with tempfile.TemporaryDirectory() as directory:
			with patch("src.resolve.get_grype_database", return_value={}):
				resolve_unknown_scores(directory, "yes")

	def test_resolve_missing_path_returns_false_before_loading_database(self):
		with tempfile.TemporaryDirectory() as directory:
			path = os.path.join(directory, "missing.json")
			with patch("src.resolve.get_grype_database") as database:
				self.assertFalse(resolve_unknown_scores(path, "yes"))
			database.assert_not_called()

	def test_resolve_unexpected_format_prompts_and_retries_after_compression(self):
		with tempfile.TemporaryDirectory() as directory:
			path = os.path.join(directory, "grype.json")
			with open(path, "w", encoding="utf-8") as report:
				json.dump({"matches": []}, report)
			compressed = os.path.join(directory, "compressed.json")
			def compress(file_path):
				with open(file_path, "w", encoding="utf-8") as report:
					json.dump([], report)
				return True
			with patch("src.resolve.get_grype_database", return_value={}):
				self.assertTrue(resolve_unknown_scores(
					path,
					"yes",
					input_func=lambda _prompt: "y",
					compress_func=compress,
				))

	def test_resolve_unexpected_format_can_decline_compression(self):
		with tempfile.TemporaryDirectory() as directory:
			path = os.path.join(directory, "grype.json")
			with open(path, "w", encoding="utf-8") as report:
				json.dump({"matches": []}, report)
			with patch("src.resolve.get_grype_database", return_value={}):
				self.assertFalse(resolve_unknown_scores(
					path,
					"yes",
					input_func=lambda _prompt: "n",
					compress_func=lambda _path: True,
				))


class UtilityScriptTests(unittest.TestCase):
	def load_module(self, path):
		spec = importlib.util.spec_from_file_location("vera_test_module", path)
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
		return module

	def test_online_exploit_helpers(self):
		path = os.path.join(
			os.path.dirname(__file__), "..", "src", "parser", "utils",
			"get_online_exploits_multiple.py",
		)
		module = self.load_module(path)
		self.assertEqual(module.cve_year("CVE-2024-1234"), 2024)
		self.assertEqual(module.cve_year("invalid"), 0)
		self.assertEqual(module.normalize_product_names("libfoo"), {"libfoo", "foo"})
		self.assertEqual(module.extract_product_name({"url": "https://github.com/org/demo"}), "demo")
		self.assertEqual(module.exploit_marker({"source": "github", "stars": 12}), "12*")

	def test_recursive_minify_script(self):
		with tempfile.TemporaryDirectory() as directory:
			input_path = os.path.join(directory, "input.csv")
			output_path = os.path.join(directory, "output.csv")
			with open(input_path, "w", encoding="utf-8", newline="") as file:
				file.write("openssl,3.0.0\nopenssl-libs,3.0.0\n")
			script = os.path.join(
				os.path.dirname(__file__), "..", "src", "parser", "utils",
				"recursive-minify.py",
			)
			result = subprocess.run(
				["python3", script, "0", input_path, output_path],
				check=False,
				capture_output=True,
				text=True,
			)
			self.assertEqual(result.returncode, 0)
			with open(output_path, "r", encoding="utf-8") as file:
				self.assertIn("openssl=3.0.0", file.read())


class ShellScriptTests(unittest.TestCase):
	def test_bash_scripts_have_valid_syntax(self):
		root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
		scripts = []
		for directory, _, filenames in os.walk(root):
			if "/.git/" in directory or "/build/" in directory:
				continue
			for filename in filenames:
				if filename.endswith(".sh"):
					scripts.append(os.path.join(directory, filename))
		self.assertTrue(scripts)
		for script in scripts:
			if script.endswith("/.sh"):
				continue
			result = subprocess.run(
				["bash", "-n", script],
				check=False,
				capture_output=True,
				text=True,
			)
			self.assertEqual(result.returncode, 0, f"{script}: {result.stderr}")
