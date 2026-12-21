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

## Why use VERA?

VERA isn't designed to completely replace other tools, it is designed to complement them, with:
- Combine and compare reports from different scanners.
- Filter findings by CVSS, EPSS, CISA KEV, attack type, product, or package.
- Resolve CVE and package information without repeatedly querying remote APIs.
- Search CVEs in Android, Linux, containers, and VxWorks/ROS 2 environments.
- Check whether a symbole/function is present on the system, and if it is actually used by any binary/library

## Responsible use

VERA includes features that look up public exploit information and, in some modes, run exploit helpers and privilege-escalation tooling. Use these features only on systems you own or have explicit written authorization to test. Vulnerability findings should be handled through coordinated disclosure, and you are responsible for complying with the laws and policies that apply to your environment.

## Requirements

- __Python 3.9+__
- __Docker__
- __jq:__ report parsing
- __SQLite3:__ CVE database
- [__Grype__ (recommended scanner)](https://github.com/anchore/grype)
- [__CVE Binary Tool__ (recommended scanner)](https://github.com/ossf/cve-bin-tool)

__Recommended OS:__ Debian/Ubuntu (macOS untested)

__Note:__
We recommend Grype and CVE Binary Tool because they appeared to be more efficient than others in our tests.


Additional tools required by some features:
| Feature | Tools |
| --- | --- |
| CVE information | CVE List V5, `grype`, `sqlite3` |
| Android scanning | [Android studio/ADB](https://developer.android.com/studio) |
| Disk-image import | `virt-tar-out` (`libguestfs-tools`) |
| JSON parsing and HTTP response parsing | `jq` |
| Android app analysis | [Frida](https://github.com/frida/frida) |

## Installation

### Prerequisites
```sh
sudo apt update
sudo apt install -y jq android-tools-adb libguestfs-tools python3-pip sqlite3
curl -sSfL https://get.anchore.io/grype | sudo sh -s -- -b /usr/local/bin
python3 -m pip install --user cve-bin-tool
```

### Manual
Clone VERA with its submodules:
```sh
git clone --depth 1 --recurse-submodules \
  https://github.com/EternalDreamer01/vera.git
cd vera
pip3 install -e .
```

### PyPI
```sh
pip3 install vera-cve-tools
vera update # pull/update cvelistV5 and Android vulnerabilities
```

When installing VERA as a Python package, `cvelistV5` is not bundled in the wheel.
Initialize or refresh it with `vera update`, or set `CVELIST_DIRECTORY` to an existing
`cvelistV5` checkout. VERA uses `$HOME/.vera` as its default workspace.
Set `VERA_WORKSPACE` to override it. CVE data is stored under
`$VERA_WORKSPACE/cvelistV5`, and the Android vulnerability archive under
`$VERA_WORKSPACE/android.zip`.
Ignore files are under `$VERA_WORKSPACE/inspectignore`, and downloaded or
imported exploits are under `$VERA_WORKSPACE/exploit`.

Open the ignore directory or edit a file:
```sh
vera ignore
vera ignore custom.conf
```

<details>
  <summary style="cursor:pointer;"><b>Optional tools</b></summary>

```sh
# Trivy (Debian/Ubuntu)
sudo apt-get install -y wget apt-transport-https gnupg
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key \
  | gpg --dearmor \
  | sudo tee /usr/share/keyrings/trivy.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
  | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt-get update
sudo apt-get install -y trivy

# OSV-Scanner (requires a compatible Go toolchain)
go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest
```

Optional autocompletion:
```sh
# Bash
echo "source $PWD/src/autocompletion.sh" >> ~/.bashrc

# Zsh
echo "source $PWD/src/autocompletion.sh" >> ~/.zshrc
```

</details>

## Quick start

Update the CVE database:
```sh
vera update  # alias: vera u
```

### Scan
```sh
vera scan <scanner> <container>
vera scan grype ubuntu:22.04
vera scan cbt # default to Android emulator scanning
```
Results are stored under
`$HOME/.vera/out/os/<OS>/<VERSION>/` by default, or under
`$VERA_WORKSPACE/out/os/<OS>/<VERSION>/` when `VERA_WORKSPACE` is set.

### Inspect reports

*After scanning its docker container:*
```sh
vera inspect ubuntu:22.04
vera inspect ubuntu:22.04 --filter-out=dos,stdlib
vera inspect ubuntu:22.04 --sort=epss
```
```sh
$ vera inspect <container/file>
$ vera inspect ubuntu:22.04
CVSS  EPSS     Product         Ecosystem     ID               Cat.
...
7.2   0.00088  acl=2.3.1       ubuntu-22.04  CVE-2026-54370   LPE  
7.4   0.00198  glibc=2.35      ubuntu-22.04  CVE-2026-146838  LPE  
7.5   0.01121  pcre2=10.39     ubuntu-22.04  CVE-2022-41409   DoS  
7.5   0.01588  libzstd=1.4.8   ubuntu-22.04  CVE-2022-4899    DoS  
7.5   0.02049  krb5=1.19.2     ubuntu-22.04  CVE-2018-5709    RCE  
7.5   0.02337  glibc=2.35      ubuntu-22.04  CVE-2016-20013   DoS  
7.5   0.03076  pcre3=2;8.39    ubuntu-22.04  CVE-2017-11164   DoS  
7.8   0.00442  perl=5.34.0     ubuntu-22.04  CVE-2023-47039   LPE  
8.1   0.01742  perl=5.34.0     ubuntu-22.04  CVE-2023-31486   RCE  
8.2   0.00385  krb5=1.19.2     ubuntu-22.04  CVE-2026-144713  RCE
```

### CVE records
```sh
$ vera cve <CVE-ID> <option>
$ vera cve CVE-2024-1234 info
EPSS:       0.01593
Percentile: 0.77021

CVSS 3.1:   6.4

The Exclusive Addons for Elementor plugin for WordPress is vulnerable to Stored Cross-Site Scripting via data attribute in all versions up to, and including, 2.6.9 due to insufficient input sanitization and output escaping. This makes it possible for authenticated attackers, with contributor access or higher, to inject arbitrary web scripts in pages that will execute whenever a user accesses an injected page.


Found: 2 potential exploit(s) for CVE-2024-1234
   https://www.exploit-db.com/exploits/52126
...
```

### Analysis
Analysis primarily aims to ensure a CVE presence and usage in any binary/library, with the following steps:
1. **Ensure it hasn't been patched through changelog lookup**
	- Skippable if you used a scanner with tracking mechanism capabilities (e.g, Grype, Trivy, OSV)
2. **Verify the vulnerable symbol/function presence on the system, and get its location if it exists**
	- You shall see the CVE information to know the vulnerable symbol/function
3. **Search the callers of the vulnerable symbol/function**. Doing so, the script `vera search-callers` will:
	1. Perform a reverse recursive call graph, to determine all the symbols/functions that call the vulnerable symbol/function. Configurable with `--depth` (default to unlimited)
	2. Find and return all the files that use any of the symbols/functions found previously. Configurable with `-d/--directory` (default to /usr/bin and /boot), `-t/--text-only` to check text files only
<!-- 4. (Android only) **Identify precisely how/when the vulnerable function is called** -->


<details>
  <summary style="cursor:pointer;"><b>Example:</b></summary>

```sh
# Ensure the CVE hasn't been patched
#  Skip if you used a scanner with tracking mechanism capabilities (e.g, Grype, Trivy, OSV)
$ vera changelog <container> <product> <CVE-ID>
$ vera changelog ubuntu:22.04 openssl CVE-2024-1234
CVE-2024-1234 not fixed ⨯

# Verify symbol/function presence on the system
# And eventually get its location
$ vera search-symbol <symbol/function> <container>
$ vera search-symbol EVP_PKEY_decrypt ubuntu:22.04
[*] Installing dependencies inside container...
[+] Dependencies installed.

ubuntu:22.04

[########################################] | 100% Completed | 701.98 ms
[+] 'EVP_PKEY_decrypt' is defined in:
   /usr/lib/x86_64-linux-gnu/libcrypto.so.3


# Search the callers of the vulnerable symbol/function
$ vera search-callers [ -d DIRECTORY ] <symbol-location> <symbol/function> <container>
$ vera search-callers -d /usr/lib /usr/lib/x86_64-linux-gnu/libcrypto.so.3  EVP_PKEY_decrypt ubuntu:22.04
[*] Installing dependencies inside container...
[+] Dependencies installed.

ubuntu:22.04:

[*] Parsing shared library: /usr/lib/x86_64-linux-gnu/libcrypto.so.3 ...
[*] Found 2163 functions depending on EVP_PKEY_decrypt
[*] Scanning 619 ELF/DEX binaries in ['/usr/lib']...
[########################################] | 100% Completed | 31.71 s
[+] Binaries that reference dependent functions:
  /usr/lib/x86_64-linux-gnu/libcrypto.so.3
  /usr/lib/x86_64-linux-gnu/libssl.so.3
  /usr/lib/x86_64-linux-gnu/libdb-5.3.so
  /usr/lib/x86_64-linux-gnu/libbsd.so.0.11.5
  /usr/lib/x86_64-linux-gnu/libmd.so.0.0.5
  /usr/lib/x86_64-linux-gnu/krb5/plugins/preauth/spake.so
  /usr/lib/x86_64-linux-gnu/ossl-modules/legacy.so
  /usr/lib/x86_64-linux-gnu/engines-3/loader_attic.so
  /usr/lib/x86_64-linux-gnu/engines-3/afalg.so
  /usr/lib/x86_64-linux-gnu/engines-3/padlock.so
  /usr/lib/x86_64-linux-gnu/sasl2/libntlm.so.2.0.25
  /usr/lib/x86_64-linux-gnu/sasl2/libscram.so.2.0.25
  /usr/lib/python3.10/lib-dynload/_ssl.cpython-310-x86_64-linux-gnu.so
  /usr/lib/python3.10/lib-dynload/_hashlib.cpython-310-x86_64-linux-gnu.so
```

</details>

## Scanning

### Docker images

```sh
vera scan grype ubuntu:22.04 ubuntu:20.04
vera scan trivy ubuntu:22.04
vera scan osv ubuntu:22.04
```

### Disk images

Import a VMDK, IMG, RAW, QCOW2, or compressed disk image (ZIP, TAR, XZ, GZ) as a Docker image:
```sh
vera import-image /path/to/image.{vmdk,raw,qcow2,img} image-name
vera import-image /path/to/image.vmdk.xz image-name
```
The script requires `virt-tar-out` for VMDK/IMG images and may need Docker
privileges to complete the import.

### Android devices and emulators

Update both the CVE List V5 and Android vulnerability database:
```sh
vera update  # alias: vera u
```

Resolve missing scores in a report file or directory:
```sh
vera resolve out/
vera resolve out/report.json --allow-local no
```

Connect an Android device or start an emulator, then run:
```sh
vera scan cbt
```

The Android path uses ADB and may request root access.

## Inspecting reports

The default report path is:
```text
$HOME/.vera/out/os/<OS>/<VERSION>/<STATE>.<SCANNER>.json
```

Common inspection commands:
```sh
# Report overview
vera inspect android/32/raw.vanir.json

# Complete finding list
vera inspect android/32/raw.vanir.json -A

# Combine the default report with another scanner
vera inspect android/32 --cbt

# Search for online exploits/poc (can take a moment)
vera inspect android/32 --exploit

# Exclude findings
vera inspect android/32 --filter-out=dos,stdlib

# Sort by EPSS
vera inspect android/32 --sort=epss

# All available inspection options
vera inspect --help
```

Inspect a specific CVE:
```sh
vera cve CVE-2022-35737
vera cve CVE-2022-35737 info
vera cve CVE-2022-35737 score
vera cve CVE-2022-35737 exploit
```

Android Security Bulletin IDs are also supported:
```sh
vera cve ASB-A-266433089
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

## Citation

If our paper or this code is useful for your research, please cite our paper:

```bibtex
@article{simon2026monitoring,
	author={Simon, Dimitri and Hammi, Badis and Garcia-Alfaro, Joaquin and Debar, Hervé},
	journal={IEEE Internet of Things Journal},
	title={Monitoring Vulnerabilities in Next-Generation Automotive Operating Systems},
	year={2026},
	volume={13},
	number={20},
	pages={46299-46317},
	doi={10.1109/JIOT.2026.3711962}
}
```

## License

See [LICENSE](LICENSE).
