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


def resolve_cvelist_directory():
    configured = os.getenv("CVELIST_DIRECTORY")
    if configured:
        return str(Path(configured).expanduser())

    submodule = os.getenv("CVE_SUBMODULE_PATH")
    if submodule:
        return str(Path(submodule).expanduser())

    workspace = os.getenv("VERA_WORKSPACE")
    if workspace:
        return str(Path(workspace).expanduser() / "cvelistV5")

    return str(Path.cwd() / "cvelistV5")


CVELIST_DIRECTORY = resolve_cvelist_directory()
if CVE_SUBMODULE_PATH is None:
    CVE_SUBMODULE_PATH = CVELIST_DIRECTORY
ANDROID_VULNERABILITY_ARCHIVE = os.getenv(
    "ANDROID_VULNERABILITY_ARCHIVE",
    str(Path(os.getenv("VERA_WORKSPACE", os.getcwd())).expanduser() / "android.zip"),
)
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
