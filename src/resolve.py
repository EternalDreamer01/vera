
import json, os
import subprocess
import tempfile
from pathlib import Path
from .utils import *
from rich.progress import Progress, BarColumn, TimeRemainingColumn, TextColumn
import csv
import sqlite3
from cvss import CVSS2, CVSS3, CVSS4


def get_grype_database() -> dict[tuple[str, float]]:
	db_path = str(Path.home()) + "/.cache/grype/db/6/vulnerability.db"

	if not os.path.isfile(db_path):
		wprint("Grype database not found")
		return {}

	conn = sqlite3.connect(db_path)
	cursor = conn.cursor()

	# -------------------------
	# Load EPSS data
	# -------------------------
	cursor.execute("SELECT cve, epss, percentile FROM epss_handles")
	epss_data = {
		cve: {"epss": epss, "percentile": percentile}
		for cve, epss, percentile in cursor.fetchall()
	}

	# -------------------------
	# Load KEV data
	# -------------------------
	cursor.execute("SELECT cve FROM known_exploited_vulnerability_handles")
	kev_set = {row[0] for row in cursor.fetchall()}

	# -------------------------
	# Load CVSS data
	# -------------------------
	cursor.execute("""
		SELECT COUNT(id)
		FROM blobs
		WHERE value LIKE '%"CVSS"%'
	""")
	total = cursor.fetchone()[0]
 
	cursor.execute("""
		SELECT value
		FROM blobs
		WHERE value LIKE '%"CVSS"%'
	""")

	cve_data = {}

	CVSS_FUNC = {
		"4": CVSS4,
		"3": CVSS3,
		"2": CVSS2
	}
 
	def to_float(f) -> float:
		return float(f) if f is not None else None


	with Progress(
		TextColumn("[bold]Loading CVEs"),
		BarColumn(),
		"[progress.percentage]{task.percentage:>3.1f}%",
		TimeRemainingColumn(),
	) as progress:

		task = progress.add_task("Parsing CVSS data", total=total)

		for (value,) in cursor.fetchall():
			data = json.loads(value)
			cve_id = data.get("id")
			if not cve_id:
				progress.advance(task)
				continue

			for sev in data.get("severities", []):
				if sev.get("scheme") != "CVSS":
					continue

				vector = sev["value"]["vector"]
				version = sev["value"]["version"]

				# Parse CVSS score
				try:
					cvss_score = CVSS_FUNC[version[0]](vector).base_score
				except Exception:
					cvss_score = None

				cve_data[cve_id] = {
					"vector": vector,
					"cvss": to_float(cvss_score),
					"epss": to_float(epss_data.get(cve_id, {}).get("epss")),
					"percentile": to_float(epss_data.get(cve_id, {}).get("percentile")),
					"kev": cve_id in kev_set
				}
			progress.advance(task)

	conn.close()

	print()

	return cve_data

class UnexpectedResolveFormat(Exception):
	pass


def compress_report_file(file_path: str) -> bool:
	project_root = Path(__file__).resolve().parent.parent
	compress_script = project_root / "src" / "parser" / "compress.sh"
	file_path = Path(file_path)
	fd, temporary_path = tempfile.mkstemp(
		prefix=f".{file_path.name}.",
		suffix=".tmp",
		dir=str(file_path.parent),
	)
	os.close(fd)
	try:
		with open(temporary_path, "wb") as output:
			result = subprocess.run(
				["bash", str(compress_script), str(file_path)],
				stdout=output,
				stderr=subprocess.PIPE,
			)
		if result.returncode != 0:
			eprint(result.stderr.decode("utf-8", errors="replace").strip()
				or f"Unable to compress '{file_path}'.")
			return False
		with open(temporary_path, "r", encoding="utf-8") as compressed:
			json.load(compressed)
		os.replace(temporary_path, file_path)
		oprint(f"  compressed {file_path}")
		return True
	except (json.JSONDecodeError, OSError) as error:
		eprint(f"Unable to compress '{file_path}': {error}")
		return False
	finally:
		if os.path.exists(temporary_path):
			os.unlink(temporary_path)


def resolve_unknown_scores(path: str, allow_local: str,
						  input_func=input, compress_func=compress_report_file):
	input_path = Path(path).expanduser()
	if not input_path.exists():
		eprint(f"Path not found: {input_path}")
		return False

	if input_path.is_dir():
		json_files = sorted(
			file_path for file_path in input_path.rglob("*.json")
			if file_path.is_file()
		)
		if not json_files:
			eprint(f"No JSON files found in: {input_path}")
			return False
	else:
		if not input_path.is_file():
			eprint(f"Path is not a file or directory: {input_path}")
			return False
		json_files = [input_path]

	cache_cve = get_grype_database()
	def add_cve(cve_id: str, update: dict):
		if cve_id not in cache_cve:
			cache_cve[cve_id] = update
		else:
			cache_cve[cve_id] |= update

	def _get(cve_id: str) -> dict:
		d = cache_cve.get(cve_id, {})
		if not isinstance(d, dict):
			return {}
		return d

	def resolve_unknown_score_file(file_path: str):
		data = []
		with open(file_path, "r", encoding="utf-8") as f:
			data = json.load(f)

		if not isinstance(data, list) or any(not isinstance(item, dict) for item in data):
			raise UnexpectedResolveFormat(file_path)

		modified = 0
		not_found = 0
		total = sum(1 for d in data
			if isinstance(d, dict) and (
				(d.get("state") is None or d["state"].lower() != "fixed") and (
				# d.get("score") is not None or
				d.get("name") is None or
					# d.get("vendor") is None or
					# d.get("ecosystem") is None or
				d.get("cvss") is None or (isinstance(d["cvss"], str) and d["cvss"].lower() in ["unknown", "low", "moderate", "high", "critical"]) or float(d["cvss"]) <= 0 or float(d["cvss"]) >= 10 or
				d.get("scoring_vector") is None or
				d.get("epss") is None or d.get("epss") == -1 or
				d.get("percentile") is None or d.get("percentile") == -1 or
				d.get("kev") is None
				# or d.get("cwe") is None
			))
		)
		
		if total == 0:
			iprint(f"{file_path} good")
			return
		iprint(f"Testing {file_path}")

		# with Progress() as progress:
		# 	task = progress.add_task('/'.join(file_path.split('/')), total=total)
		for obj in data:
			cvss = obj.get("cvss", -1)
			try:
				cvss = float(cvss)
			except:
				pass
			scoring_vector = obj.get("scoring_vector")
			epss = obj.get("epss", -1)
			try:
				epss = float(epss)
			except:
				pass
			percentile = obj.get("percentile", -1)
			try:
				percentile = float(percentile)
			except:
				pass
			score = obj.get("score")
			cve_id = obj.get("cveId")
			state = obj.get("state", "")
			ecosystem_id = obj.get("id") # android specific
			kev = obj.get("kev")

			product = obj.get("name")
			# cwe = obj.get("cwe")

			tmp_modified = False
			tmp_not_found = False

			if cve_id is None or state == "fixed":
				continue

			# rename
			if score is not None and cvss == -1:
				add_cve(cve_id, {
					"cvss": float(score)
				})
				obj["cvss"] = float(score)
				del obj["score"]
				tmp_modified = True

			entry = None
			if cvss is None or not isinstance(cvss, float) or cvss <= 0 or cvss > 10 \
				or scoring_vector is None \
				or product is None \
				or kev is None: # \
				# or cwe is None:
				# print(obj)
				# name = obj.get("name", "")
				# version = obj.get("version", "")
				# ecosystem = obj.get("ecosystem", "")
				# iprint(f"Looking for {cve_id}: {name}={version} {ecosystem}")
				if cache_cve.get(cve_id) is None:
					add_cve(cve_id, get_cve_data(cve_id, ecosystem_id, allow_local))
				entry = _get(cve_id)
				if cache_cve[cve_id] is not None:
					if cvss is None or not isinstance(cvss, float) or cvss < 0 or cvss > 10:
						obj["cvss"] = entry.get("cvss")
						tmp_modified = True
					if not scoring_vector:
						obj["scoring_vector"] = entry.get("vector")
						tmp_modified = True
					if not product:
						obj["name"] = entry.get("name")
						tmp_modified = True
					# if not cwe is None:
					# 	obj["cwe"] = entry.get("")
					# 	tmp_modified = True
					# obj["cvss"], obj["scoring_vector"], obj["name"], obj["cwe"] = cache_cve[cve_id]
				else:
					tmp_not_found = True
			
			if cache_cve.get(cve_id) is None:
				add_cve(cve_id, get_cve_data(cve_id, ecosystem_id, allow_local))

			if cache_cve.get(cve_id) is not None:
				if entry is None:
					entry = _get(cve_id)
				if kev is None:
					obj["kev"] = entry.get("kev", False)
					tmp_modified = True

				if	not isinstance(epss, float) or epss is None \
						or epss < 0.0 or epss > 1.0 or \
					percentile is None \
						or percentile < 0.0 or percentile > 1.0:
					obj["epss"] = entry.get("epss", -1)
					obj["percentile"] = entry.get("percentile", -1)
					tmp_modified = True
			
			if tmp_modified:
				modified += 1
			if tmp_not_found:
				not_found += 1

			print(f"\r{modified}/{total} modified | {not_found}/{total} incomplete", end='')
			# progress.update(task, advance=1/total)
		print()
		if modified != 0:
			with open(file_path, "w", encoding="utf-8") as f:
				json.dump(data, f)
			oprint(f"  saved")
		else:
			iprint(f"  no score found, nothing to update")

	resolved_all = True
	for file_path in json_files:
		try:
			resolve_unknown_score_file(str(file_path))
		except KeyboardInterrupt:
			print()
			iprint("Abort.")
			return False
		except UnexpectedResolveFormat as error:
			eprint(f"Unexpected format for file '{error}'.")
			try:
				answer = input_func(
					f"Run 'vera compress {error}' and retry resolve? [Y/n] "
				).strip().lower()
			except EOFError:
				answer = "n"
			if answer in ("", "y", "yes"):
				if compress_func(str(error)):
					try:
						resolve_unknown_score_file(str(error))
					except UnexpectedResolveFormat:
						eprint(f"Unexpected format remains for file '{error}'. Skipped.")
						resolved_all = False
					except json.JSONDecodeError as compress_error:
						eprint(f"Invalid JSON after compression: {compress_error}")
						resolved_all = False
				else:
					resolved_all = False
			else:
				iprint("Compression declined.")
				resolved_all = False
		except json.JSONDecodeError as e:
			eprint(f"Skipping {file_path}, invalid JSON: {e}")
			resolved_all = False
		except OSError as e:
			eprint(f"Cannot read {file_path}: {e}")
			resolved_all = False
	return resolved_all
