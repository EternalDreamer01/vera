import argparse
import json
import os
import tempfile
import unittest
from unittest.mock import Mock, patch

from packaging.version import Version

from src.arg import ArgEnum, Strict
from src.challenge import make_tasks, slice_pkg, test_container, write_data
from src.constants import get_cve_years
from src.load import are_any_words_in_list_case_insensitive, filter_invalid_products
from src.review_changelogs import determine_cmd, read_cves, rreplace
from src.utils import (
	deserialize,
	firstval,
	flatten,
	get_nested,
	serialize,
	command_exists,
	format_time,
)
from src.version import (
	is_affected,
	make_struct_version,
	make_struct_version_list,
	matching_parts,
	version_format,
	version_rm_suffix_and_parse,
)


class UtilityTests(unittest.TestCase):
	def test_flatten_and_firstval(self):
		self.assertEqual(flatten([[1, 2], [3]]), [1, 2, 3])
		self.assertEqual(firstval({"a": 1, "b": 2}), 1)
		self.assertEqual(firstval({}, "missing"), "missing")

	def test_nested_values(self):
		obj = {"a": {"b": [1, 2]}}
		self.assertEqual(get_nested(obj, "a.b"), [1, 2])
		self.assertEqual(get_nested(obj, "missing", 42), 42)
		self.assertEqual(get_nested(obj, ""), obj)

	def test_format_time(self):
		self.assertEqual(format_time(0), "0 us")
		self.assertEqual(format_time(61), "61 s")

	def test_json_version_round_trip(self):
		version = Version("1.2.3")
		serialized = serialize(version)
		self.assertEqual(serialized, {"_version": "1.2.3"})
		self.assertEqual(deserialize(serialized), version)
		self.assertEqual(deserialize({"a": 1}), {"a": 1})

	def test_command_exists(self):
		with patch("src.utils.shutil.which", return_value="/usr/bin/python3"):
			self.assertIn("✔", command_exists("python3"))
		with patch("src.utils.shutil.which", return_value=None):
			self.assertIn("⨯", command_exists("missing"))


class ConstantsAndArgumentTests(unittest.TestCase):
	def test_get_cve_years(self):
		with tempfile.TemporaryDirectory() as directory:
			os.mkdir(os.path.join(directory, "2024"))
			os.mkdir(os.path.join(directory, "2026"))
			os.mkdir(os.path.join(directory, "invalid"))
			self.assertEqual(get_cve_years(directory), [2024, 2026])
		self.assertEqual(get_cve_years("/path/that/does/not/exist"), [])

	def test_resolve_cvelist_directory(self):
		from src.constants import resolve_cvelist_directory
		with tempfile.TemporaryDirectory() as directory:
			with patch.dict(os.environ, {"VERA_WORKSPACE": directory}, clear=False):
				os.environ.pop("CVELIST_DIRECTORY", None)
				self.assertEqual(
					resolve_cvelist_directory(),
					os.path.join(directory, "cvelistV5"),
				)

	def test_resolve_android_vulnerability_archive(self):
		from src.constants import resolve_android_vulnerability_archive
		with tempfile.TemporaryDirectory() as directory:
			with patch.dict(os.environ, {"VERA_WORKSPACE": directory}, clear=False):
				os.environ.pop("ANDROID_VULNERABILITY_ARCHIVE", None)
				self.assertEqual(
					resolve_android_vulnerability_archive(),
					os.path.join(directory, "android.zip"),
				)

	def test_default_vera_workspace_is_in_home_directory(self):
		from src.constants import resolve_vera_workspace
		with patch.dict(os.environ, {}, clear=True):
			self.assertEqual(resolve_vera_workspace(), os.path.expanduser("~/.vera"))

	def test_workspace_has_ignore_and_exploit_directories(self):
		from src.constants import resolve_inspectignore_directory, resolve_exploit_directory
		with tempfile.TemporaryDirectory() as directory:
			with patch.dict(os.environ, {"VERA_WORKSPACE": directory}, clear=False):
				self.assertEqual(
					resolve_inspectignore_directory(),
					os.path.join(directory, "inspectignore"),
				)
				self.assertEqual(
					resolve_exploit_directory(),
					os.path.join(directory, "exploit"),
				)

	def test_arg_enums_and_update_action(self):
		parser = argparse.ArgumentParser()
		namespace = argparse.Namespace()
		self.assertEqual(Strict.STRICT_VP.value, 2)


class VersionTests(unittest.TestCase):
	def test_matching_parts(self):
		self.assertEqual(matching_parts("1.2.3", "1.2.8"), "1.2.0")
		self.assertEqual(matching_parts("1.2.3", "2.0.0"), "2.0.0")
		self.assertIsNone(matching_parts("not-a-version", "1.0"))

	def test_make_struct_version(self):
		struct = make_struct_version(">=1.2.0,<2.0.0", "equal")
		self.assertEqual(struct, [{
			"greaterThanOrEqual": Version("1.2.0"),
			"lessThan": Version("2.0.0"),
		}])
		self.assertEqual(make_struct_version("<=1.0", "equal"), [{
			"lessThanOrEqual": Version("1.0"),
		}])

	def test_make_struct_version_list(self):
		struct = make_struct_version_list([
			{"status": "affected", "version": "12.2.5-12.2.9"},
		], "Oracle Corporation", "Oracle Applications Framework")
		self.assertEqual(struct, [{
			"greaterThanOrEqual": Version("12.2.5"),
			"lessThanOrEqual": Version("12.2.9"),
		}])

	def test_version_format_and_suffix(self):
		_, formatted, struct = version_format("1.2.3", "nvidia", "cuda")
		self.assertTrue(formatted)
		self.assertEqual(struct, [{"equal": Version("1.2.3")}])
		self.assertEqual(version_rm_suffix_and_parse("1.2.3"), Version("1.2.3"))
		self.assertEqual(make_struct_version("1.2.3", "equal"), [{"equal": Version("1.2.3")}])

	def test_is_affected_exact_and_range(self):
		self.assertTrue(is_affected([{"equal": Version("1.2.3")}], "1.2.3", True))
		self.assertFalse(is_affected([{"equal": Version("1.2.3")}], "1.2.4", True))
		self.assertTrue(is_affected([{
			"greaterThanOrEqual": Version("1.0"),
			"lessThan": Version("2.0"),
		}], "1.5", True))
		self.assertFalse(is_affected([], "1.0", True))


class CVELoadingAndChallengeTests(unittest.TestCase):
	def test_load_cves_skips_malformed_json_when_formatting(self):
		import src.load as load_module
		with tempfile.TemporaryDirectory() as directory:
			year_dir = os.path.join(directory, "cves", "2026", "55xxx")
			os.makedirs(year_dir)
			open(os.path.join(year_dir, "CVE-2026-55173.json"), "w").close()
			with patch.object(load_module, "CVELIST_DIRECTORY", directory):
				result = load_module.load_cves("Formatting CVEs", 2026, write_out=True)
		self.assertEqual(result, {})

	def test_product_filter_words_and_platforms(self):
		self.assertTrue(are_any_words_in_list_case_insensitive(["linux"], ["Windows", "Linux"]))
		affected = [
			{"vendor": "debian", "product": "openssl", "platforms": ["linux"], "versions": [{"version": "1.0"}]},
			{"vendor": "debian", "product": "openssl", "platforms": ["windows"], "versions": [{"version": "1.0"}]},
		]
		filtered = filter_invalid_products(affected)
		self.assertEqual(len(filtered), 1)
		self.assertEqual(filtered[0]["product"], ["openssl"])
		self.assertEqual(filtered[0]["vendor"], "debian")
		self.assertEqual(filter_invalid_products(None), [])

	def test_slice_pkg(self):
		self.assertEqual(slice_pkg("xz-utils", 1), "xz")
		self.assertEqual(slice_pkg("python3-dask-core", 2), "python3-dask")
		self.assertEqual(slice_pkg("openssl", 1), "openssl")

	def test_make_tasks_validates_input(self):
		tasks = make_tasks(["openssl=3.0.0", "openssl=3.0.1"], False, 0)
		self.assertEqual(len(tasks), 1)
		with self.assertRaises(ValueError):
			make_tasks(["openssl"], False, 0)
		self.assertEqual(make_tasks(["=1.0"], False, 0), [])

	def test_write_data_and_test_container(self):
		data = {"cveId": "CVE-2024-1234", "cvssMaxScore": 7.5}
		affected = {"vendor": "gnu", "product": ["openssl"], "versions": [{"equal": Version("3.0.0")}]}
		result = write_data(data, affected)
		self.assertEqual(result["cveId"], "CVE-2024-1234")
		self.assertEqual(result["cvss"]["maxScore"], 7.5)
		self.assertIsNotNone(test_container(data, affected, "3.0.0", True))
		self.assertIsNone(test_container(data, affected, "3.0.1", True))


class ChangelogTests(unittest.TestCase):
	def test_rreplace(self):
		self.assertEqual(rreplace("out/os/ubuntu/22.04", "/", ":", 1), "out/os/ubuntu:22.04")

	def test_read_cves(self):
		with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as file:
			json.dump([{"name": "openssl", "cveId": "CVE-2024-1234"}], file)
			path = file.name
		try:
			_, grouped = read_cves(path)
			self.assertEqual(grouped, {"openssl": ["CVE-2024-1234"]})
		finally:
			os.unlink(path)

	def test_determine_cmd(self):
		container = Mock()
		container.exec_run.side_effect = [(0, b""), (1, b"")]
		self.assertEqual(determine_cmd(container), "apt-get changelog")
		container.exec_run.side_effect = [(1, b"")] * 3
		self.assertIsNone(determine_cmd(container))
