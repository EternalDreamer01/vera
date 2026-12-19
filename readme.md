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

## Requirements

- Python 3.9 or newer
- Docker
<!-- - Linux, macOS, or a compatible shell environment -->

Additional tools are required only for the corresponding scanner:

| Feature | Tool |
| --- | --- |
| Grype reports | `grype` |
| CVE Binary Tool reports | `cve-bin-tool` |
| OSV reports | `osv-scanner` |
| Trivy reports | `trivy` |
| Android scanning | ADB and Android Debug Bridge support |
| Disk-image import | `virt-tar-out` and `jq` |

## Installation

### Manual
Clone VERA with its submodules:
```sh
git clone --depth 1 --recurse-submodules \
  https://github.com/EternalDreamer01/vera.git
cd vera
pip3 install -e .
```

### Pypi
```sh
pip3 install vera-cve-tools
vera update # pull/update cvelistV5 and Android vulnerabilities
```

When installing VERA as a Python package, `cvelistV5` is not bundled in the wheel.
Initialize or refresh it with `vera update`, or set `CVELIST_DIRECTORY` to an existing
`cvelistV5` checkout. If `VERA_WORKSPACE` is set, VERA uses
`$VERA_WORKSPACE/cvelistV5` by default.

### Recommended external scanners
#### Grype
```sh
curl -sSfL https://get.anchore.io/grype | sudo sh -s -- -b /usr/local/bin
```
#### CVE Binary Tool
```sh
pip3 install cve-bin-tool
```

### Optional
Optional Bash and Zsh completion:
```sh
# Bash
echo "source $PWD/src/autocompletion.sh" >> ~/.bashrc

# Zsh
echo "source $PWD/src/autocompletion.sh" >> ~/.zshrc
```

## Quick start

Parse report files and CVE records:
```sh
vera inspect ubuntu/22.04
vera cve CVE-2024-1234 description
vera search openssl
```

Run binary and device analysis tools:
```sh
vera search-symbol sqlite3
vera search-callers /lib/x86_64-linux-gnu/libc.so.6 sqlite3
vera changelog ubuntu:22.04 openssl CVE-2024-1234
```

Update and format the CVE database:
```sh
vera update  # alias: vera u
```

Scan one or more images with Grype:
```sh
vera scan grype ubuntu:22.04 ubuntu:20.04
```

Results are stored under `out/os/<OS>/<VERSION>/`. Inspect a report:
```sh
vera inspect ubuntu/22.04
vera inspect ubuntu/22.04 --filter-out=dos,stdlib
vera inspect ubuntu/22.04 --sort=epss
```

## Python and shell entry points

The package installs a `vera` command and also exposes the project shell
utilities under the active Python environment.
```sh
vera help
vera scan grype ubuntu:22.04
vera import-image image.vmdk image-name
vera search-symbol EVP_PKEY_decrypt
```

Arguments after `vera scan` and `vera import-image` are passed to the
corresponding shell script. Parse and analysis commands accept their native
arguments directly.

The Python distribution omits bundled proof-of-concept files and the automated
privilege-escalation helper. `vera run` is therefore intended to be used only
from a checkout that contains an `exploit/` directory.

## Scanning

### Docker images

```sh
vera scan grype ubuntu:22.04 ubuntu:20.04
vera scan trivy ubuntu:22.04
vera scan osv ubuntu:22.04
```

### Disk images

Import a VMDK, IMG, RAW, QCOW2, or compressed disk image as a Docker image:
```sh
vera import-image /path/to/image.vmdk image-name
```

The script requires `virt-tar-out` for VMDK/IMG images and may need Docker
privileges to complete the import.

### Android devices and emulators

Update both the CVE List V5 and Android vulnerability database:
```sh
vera update  # alias: vera u
```

Connect an Android device or start an emulator, then run:
```sh
vera scan cbt
```

The Android path uses ADB and may request root access.

## Inspecting reports

The default report path is:
```text
out/os/<OS>/<VERSION>/<STATE>.<SCANNER>.json
```

Common inspection commands:
```sh
# Report overview
vera inspect android/32/raw.vanir.json

# Complete finding list
vera inspect android/32/raw.vanir.json -A

# Combine the default report with another scanner
vera inspect android/32 --cbt

# Search for likely online exploits
vera inspect android/32 --exploit

# Exclude findings by category
vera inspect android/32 --filter-out=dos,stdlib

# Sort by EPSS
vera inspect android/32 --sort=epss

# All available inspection options
vera inspect --help
```

Inspect a specific CVE:
```sh
vera cve CVE-2022-35737
vera cve CVE-2022-35737 description
vera cve CVE-2022-35737 score
vera cve CVE-2022-35737 exploit
```

Android Security Bulletin IDs are also supported:
```sh
vera cve ASB-A-266433089
```

## Analysis

### Check function usage

Check whether a function is present in a static-linked binary or library:
```sh
vera search-symbol EVP_PKEY_decrypt
```

Dynamic linking and copied runtime code are not detected by this check.

### Check package changelogs

```sh
vera changelog ubuntu:20.04 openssl CVE-2024-2511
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

## Contributing and security

Small documentation, parser, scanner, and test improvements are welcome.
When reporting a security issue or a potentially unsafe finding, include:
- VERA version or commit
- OS, package, or container image
- Scanner and command used
- Relevant logs or sanitized output

## License

See [LICENSE](LICENSE).
