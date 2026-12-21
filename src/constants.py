#!/usr/bin/python3
################################################################################
# @file      constants.py
# @brief     
# @date      Sa Jul 2025
# @author    Dimitri Simon
# 
# PROJECT:   src
# 
# MODIFIED:  Sat Jul 19 2025
# BY:        Dimitri Simon
# 
# Copyright (c) 2025 Dimitri Simon
# 
################################################################################


from dotenv import load_dotenv
import os
import shutil
from pathlib import Path

load_dotenv()

CVE_SUBMODULE_PATH = os.getenv("CVE_SUBMODULE_PATH")
CVE_SUBMODULE_URL = os.getenv("CVE_SUBMODULE_URL", "https://github.com/CVEProject/cvelistV5.git")
ANDROID_VULNERABILITY_URL = os.getenv(
    "ANDROID_VULNERABILITY_URL",
    "https://storage.googleapis.com/osv-vulnerabilities/Android/all.zip",
)

DEFAULT_START_YEAR = int(os.getenv("DEFAULT_START_YEAR", "2017"))
DEFAULT_TEST_YEAR = int(os.getenv("DEFAULT_TEST_YEAR", str(DEFAULT_START_YEAR)))
DEFAULT_TEST_INPUT_FILE = os.getenv("DEFAULT_TEST_INPUT_FILE")
DEFAULT_TEST_OUTPUT_FILE = os.getenv("DEFAULT_TEST_OUTPUT_FILE")

IMPERFECT_MATCH_VERSION_MARGIN = float(os.getenv("IMPERFECT_MATCH_VERSION_MARGIN", "0.8"))


def resolve_vera_workspace():
    configured = os.getenv("VERA_WORKSPACE")
    if configured:
        return str(Path(configured).expanduser())
    return str(Path.home() / ".vera")


def resolve_inspectignore_directory():
    return str(Path(resolve_vera_workspace()) / "inspectignore")


def resolve_exploit_directory():
    return str(Path(resolve_vera_workspace()) / "exploit")


def ensure_vera_directories():
    workspace = Path(resolve_vera_workspace())
    inspectignore = workspace / "inspectignore"
    exploit = workspace / "exploit"
    inspectignore.mkdir(parents=True, exist_ok=True)
    exploit.mkdir(parents=True, exist_ok=True)

    project_root = Path(__file__).resolve().parent.parent
    source_inspectignore = project_root / "inspectignore"
    source_exploit = project_root / "exploit"
    if source_inspectignore.is_dir():
        for source in source_inspectignore.iterdir():
            destination = inspectignore / source.name
            if not destination.exists():
                if source.is_dir():
                    shutil.copytree(source, destination)
                else:
                    shutil.copy2(source, destination)
    if source_exploit.is_dir():
        for source in source_exploit.iterdir():
            destination = exploit / source.name
            if not destination.exists():
                if source.is_dir():
                    shutil.copytree(source, destination)
                else:
                    shutil.copy2(source, destination)


ensure_vera_directories()


def resolve_cvelist_directory():
    configured = os.getenv("CVELIST_DIRECTORY")
    if configured:
        return str(Path(configured).expanduser())

    submodule = os.getenv("CVE_SUBMODULE_PATH")
    if submodule:
        return str(Path(submodule).expanduser())

    workspace = resolve_vera_workspace()
    return str(Path(workspace) / "cvelistV5")


CVELIST_DIRECTORY = resolve_cvelist_directory()
if CVE_SUBMODULE_PATH is None:
    CVE_SUBMODULE_PATH = CVELIST_DIRECTORY


def resolve_android_vulnerability_archive():
    configured = os.getenv("ANDROID_VULNERABILITY_ARCHIVE")
    if configured:
        return str(Path(configured).expanduser())

    workspace = resolve_vera_workspace()
    return str(Path(workspace) / "android.zip")


ANDROID_VULNERABILITY_ARCHIVE = resolve_android_vulnerability_archive()
IGNORED_PREFIX = r"^(python3?|(ros|linux|golang|r|ruby)-[a-z]+)-|(nvidia|microsoft)(\s+|-)"
SLIGHT_FORMAT = r"-|_|\&| "
DEFAULT_OUT = "out.json"
UPGRADE_NON_AVAILABLE = "true" # N/A upgrade value
HOST_CACHE_PATH = os.path.expanduser("~/.cache/cve-bin-tool")

VERSION_KEY = "_version"


def get_cve_years(cve_directory):
    if not os.path.exists(cve_directory):
        return []
    try:
        return sorted(list(map(int, filter(str.isdigit, os.listdir(cve_directory)))))
    except (ValueError, TypeError):
        return []

CVE_YEARS = []

# Lowercase
KNOWN_PRODUCT_VENDOR = {
	"python": ["python", "n/a"],
	"ros": ["open robotics"],
	"linux": ["linux", "n/a"],
	"apt": ["debian"],
	"yum": ["yum"],
	"dnf": ["dnf"],
	# "golang": "Google",
	# "r": "r_project",
	# "ruby": ["ruby-lang", "n/a"],
	"dash": ["debian", "dash"],
	"gzip": ["gzip", "gnu", "n/a"],
	"login": ["linux", "debian", "n/a"],
	"dpkg": ["debian"],
	"git": ["git"],
	# "nvidia": "NVIDIA Corporation",
	# "microsoft": "Microsoft Corporation"
}
