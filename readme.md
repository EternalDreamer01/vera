# VERA

VERA is a vulnerability analysis toolkit for scanning container images,
operating systems, Android images, and package lists. It combines CVE data
with multiple scanners and report-processing tools to filter, prioritize,
and compare vulnerability results.

Supported data and integrations include:

- [Grype](https://github.com/anchore/grype)
- [CVE Binary Tool](https://github.com/ossf/cve-bin-tool)
- [OSV-Scanner](https://github.com/google/osv-scanner)
- [Trivy](https://github.com/aquasecurity/trivy)
- [Vanir](https://github.com/google/vanir)
- [Yocto `cve-check`](https://docs.yoctoproject.org/dev/dev-manual/vulnerabilities.html)
- [CVE List V5](https://github.com/CVEProject/cvelistV5)
- [pip-audit](https://github.com/pypa/pip-audit)
- [Docker SDK for Python](https://docker-py.readthedocs.io/)

## Why use VERA?

- Combine and compare reports from different scanners.
- Filter findings by CVSS, EPSS, CISA KEV, attack type, product, or package.
- Resolve CVE and package information without repeatedly querying remote APIs.
- Search CVEs in Android, Linux, containers, and VxWorks/ROS 2 environments.
- Check whether a package or function appears in a binary or library.

VERA's built-in matching uses package-name and version heuristics. This may
produce false positives or false negatives. Start with strict matching for
more precise results:

```sh
vera scan --strict -d os ubuntu:22.04
```

## Requirements

- Python 3.9 or newer
- Docker
<!-- - Linux, macOS, or a compatible shell environment -->

Additional tools are required only for the corresponding scanner:

| Feature | Tool |
| --- | --- |
| Built-in Docker scanner | Docker |
| Grype reports | `grype` |
| CVE Binary Tool reports | `cve-bin-tool` |
| OSV reports | `osv-scanner` |
| Trivy reports | `trivy` |
| Android scanning | ADB and Android Debug Bridge support |
| Disk-image import | `virt-tar-out` and `jq` |

## Installation

Clone VERA with its submodules:
```sh
git clone --depth 1 --recurse-submodules \
  https://github.com/EternalDreamer01/vera.git
cd vera
pip3 install -e .
```

Run VERA from the repository root. VERA reads the local CVE database and writes
output relative to the current working directory.

Install Grype when it is needed:
```sh
curl -sSfL https://get.anchore.io/grype |
  sudo sh -s -- -b /usr/local/bin
```

Optional Bash and Zsh completion:

```sh
# Bash
echo "source $PWD/src/autocompletion.sh" >> ~/.bashrc

# Zsh
echo "source $PWD/src/autocompletion.sh" >> ~/.zshrc
```

## Quick start

Update and format the CVE database:
```sh
vera scan --update
```

Scan a Docker image with VERA's built-in scanner:
```sh
vera scan -d os ubuntu:22.04
```

Scan one or more images with Grype:
```sh
vera scan grype ubuntu:22.04 ubuntu:20.04
```

Results are stored under `out/os/<OS>/<VERSION>/`. Inspect a report:
```sh
vera parse inspect ubuntu/22.04
vera parse inspect ubuntu/22.04 --filter-out=dos,stdlib
vera parse inspect ubuntu/22.04 --sort=epss
```

Show a summary table:
```sh
vera parse table
```

## Python and shell entry points

The package installs a `vera` command and also exposes the project shell
utilities under the active Python environment.
```sh
vera parse help
vera scan grype ubuntu:22.04
vera import-image image.vmdk image-name
vera analyse function ubuntu:20.04 EVP_PKEY_decrypt
```

Arguments after `vera parse`, `vera scan`, `vera analyse`, and
`vera import-image` are passed to the corresponding shell script.

The Python distribution omits bundled proof-of-concept files and the automated
privilege-escalation helper. `vera run` is therefore intended to be used only
from a checkout that contains an `exploit/` directory.

## Scanning

### Docker images

```sh
vera scan -d os ubuntu:22.04 ubuntu:20.04
vera scan grype ubuntu:22.04 ubuntu:20.04
vera scan trivy ubuntu:22.04
vera scan osv ubuntu:22.04
```

Use `--strict` to require closer package and version matches:
```sh
vera scan --strict -d os ubuntu:22.04
```

Use `--year` to change the earliest CVE year considered:
```sh
vera scan --year 2024 -d os ubuntu:22.04
```

### Disk images

Import a VMDK, IMG, RAW, QCOW2, or compressed disk image as a Docker image:
```sh
vera import-image /path/to/image.vmdk image-name
```

The script requires `virt-tar-out` for VMDK/IMG images and may need Docker
privileges to complete the import.

### Android devices and emulators

Download the Android vulnerability database:
```sh
mkdir -p android
wget -O android/all.zip \
  https://storage.googleapis.com/osv-vulnerabilities/Android/all.zip
unzip android/all.zip -d android/
```

Connect an Android device or start an emulator, then run:
```sh
vera scan cbt
```

The Android path uses ADB and may request root access.

### Package lists

Debian and derivatives:
```sh
apt list --installed > packages.txt
```

Fedora:
```sh
dnf list installed > packages.txt
```

OpenSUSE:
```sh
rpm -qa --queryformat '%{NAME}/now %{VERSION}\n' > packages.txt
```

Before using the package-list workflow, inspect `vera scan --help` for the
current package and file options.

## Inspecting reports

The default report path is:
```text
out/os/<OS>/<VERSION>/<STATE>.<SCANNER>.json
```

Common inspection commands:
```sh
# Report overview
vera parse inspect android/32/raw.vanir.json

# Complete finding list
vera parse inspect android/32/raw.vanir.json -A

# Combine the default report with another scanner
vera parse inspect android/32 --cbt

# Search for likely online exploits
vera parse inspect android/32 --exploit

# Exclude findings by category
vera parse inspect android/32 --filter-out=dos,stdlib

# Sort by EPSS
vera parse inspect android/32 --sort=epss

# All available inspection options
vera parse inspect --help
```

Inspect a specific CVE:
```sh
vera parse cve CVE-2022-35737
vera parse cve CVE-2022-35737 description
vera parse cve CVE-2022-35737 score
vera parse cve CVE-2022-35737 exploit
```

Android Security Bulletin IDs are also supported:
```sh
vera parse cve ASB-A-266433089
```

## Analysis

### Check function usage

Check whether a function is present in a static-linked binary or library:
```sh
vera analyse function ubuntu:20.04 EVP_PKEY_decrypt
vera analyse function ubuntu:20.04 EVP_PKEY_decrypt /usr/lib
```

Dynamic linking and copied runtime code are not detected by this check.

### Check package changelogs

```sh
vera analyse changelog ubuntu:20.04 openssl CVE-2024-2511
```

## Testing

Run the unit test suite from the repository root:
```sh
python -m unittest discover -s tests -v
```

## Docker Compose

Build the test images declared in `compose.yml`:
```sh
docker compose up --build
```

Use this only in an environment with sufficient disk, memory, and network
access. Individual services require platform-specific toolchains and licenses.

Platform-specific build instructions are available in:
- [VxWorks build environment](docker/vxbuild/22.04/README.md)
- [VxWorks ROS 2 build environment](docker/vxros2build/humble/README.md)

## How matching works

During `--update`, VERA normalizes CVE records into a format designed for
fast local matching.

The built-in matcher may apply these assumptions:
- Package names can contain a suffix after `-`, space, or `_`.
- Vendor prefixes such as `python3-`, `golang-`, `ros-`, `r-`, or `linux-`
  may be removed.
- Package names may omit separators, such as `7-zip` and `7zip`.
- Product fields may include a vendor, for example `gnu/wget`.
- Product fields may contain several products separated by `,`, `;`, or `:`.
- Imperfect matches may be allowed when major versions are within a configurable
  margin. The margin is controlled by `IMPERFECT_MATCH_VERSION_MARGIN` in
  `.env`.

Use `--strict` or `--update --year` when the search needs to be more precise.

## CVEs before 2017

CVE records from before 2017 are less consistently formatted and do not always
contain structured vendor, product, or affected-version fields. VERA defaults
to scanning from 2017.

You can set another year with `--year`; older searches may be slower and less
complete.

## Contributing and security

Small documentation, parser, scanner, and test improvements are welcome.
When reporting a security issue or a potentially unsafe finding, include:
- VERA version or commit
- OS, package, or container image
- Scanner and command used
- Relevant logs or sanitized output

## License

See [LICENSE](LICENSE).
