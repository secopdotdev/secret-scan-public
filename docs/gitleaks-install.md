# gitleaks Installation Guide

`secret-scan` requires **gitleaks >= 8.30.1** on `PATH`.

> **Minimum version:** `8.30.1` — the first version with the full-history regression
> fix (issue #1522) and stable `git --pre-commit --staged` API.

---

## Download

Download from the [official GitHub releases page](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1):

| Platform      | Architecture | Archive |
|---|---|---|
| Linux         | x86_64 (amd64) | `gitleaks_8.30.1_linux_x64.tar.gz` |
| Linux         | arm64          | `gitleaks_8.30.1_linux_arm64.tar.gz` |
| Linux         | armv7          | `gitleaks_8.30.1_linux_armv7.tar.gz` |
| macOS         | arm64 (Apple Silicon) | `gitleaks_8.30.1_darwin_arm64.tar.gz` |
| macOS         | x86_64         | `gitleaks_8.30.1_darwin_x64.tar.gz` |
| Windows       | x86_64 (amd64) | `gitleaks_8.30.1_windows_x64.zip` |
| Windows       | arm64          | `gitleaks_8.30.1_windows_arm64.zip` |

---

## SHA-256 Checksums (v8.30.1)

Verify your download against these checksums before installing.

```
b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5  gitleaks_8.30.1_darwin_arm64.tar.gz
dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709  gitleaks_8.30.1_darwin_x64.tar.gz
e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080  gitleaks_8.30.1_linux_arm64.tar.gz
5c2a4ee657a27614e10352bed2b8f1018ef9b05fc6c037cf737776bbe1255766  gitleaks_8.30.1_linux_armv6.tar.gz
8d39f0d94ba0d774b2282187656fb039a2d82893ec1fd6be7d7121aae759a57d  gitleaks_8.30.1_linux_armv7.tar.gz
a87ba11adab22b4d6c6ea28b2da60f09154d5c2fdb44d4b07015d1e0433daecb  gitleaks_8.30.1_linux_x32.tar.gz
551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  gitleaks_8.30.1_linux_x64.tar.gz
b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f  gitleaks_8.30.1_windows_arm64.zip
190ad53db301eec3e90afe3a1a75270768b8ebf89e731345e19421c32c1ae1a1  gitleaks_8.30.1_windows_x32.zip
d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e  gitleaks_8.30.1_windows_x64.zip
```

These checksums were retrieved from the official release at
`https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt`
on 2026-06-11.

---

## Verification (Linux/macOS)

```bash
# Download the archive and checksums file
curl -LO https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
curl -LO https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt

# Verify checksum (grep for your specific file)
sha256sum --check <(grep linux_x64 gitleaks_8.30.1_checksums.txt)
# Expected: gitleaks_8.30.1_linux_x64.tar.gz: OK

# Extract and install
tar -xzf gitleaks_8.30.1_linux_x64.tar.gz
sudo mv gitleaks /usr/local/bin/
gitleaks version  # Should print: 8.30.1
```

## Verification (macOS)

```bash
# macOS Apple Silicon (arm64)
curl -LO https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_arm64.tar.gz
curl -LO https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt

shasum -a 256 gitleaks_8.30.1_darwin_arm64.tar.gz
# Expected: b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5

tar -xzf gitleaks_8.30.1_darwin_arm64.tar.gz
sudo mv gitleaks /usr/local/bin/
gitleaks version  # Should print: 8.30.1
```

## Verification (Windows)

```powershell
# Download
Invoke-WebRequest -Uri "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_windows_x64.zip" -OutFile "gitleaks_8.30.1_windows_x64.zip"

# Verify checksum
(Get-FileHash "gitleaks_8.30.1_windows_x64.zip" -Algorithm SHA256).Hash.ToLower()
# Expected: d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e

# Extract and add to PATH
Expand-Archive gitleaks_8.30.1_windows_x64.zip -DestinationPath C:\tools\gitleaks
# Add C:\tools\gitleaks to your $env:PATH

gitleaks version  # Should print: 8.30.1
```

---

## Alternative: Install via package manager

### Homebrew (macOS/Linux)

```bash
brew install gitleaks
```

Note: Homebrew may install a newer version than 8.30.1. The `secret-scan` minimum
version check accepts any version >= 8.30.1, so a newer version is fine.

### winget (Windows)

```powershell
winget install gitleaks
```

### Go install (from source — requires Go >= 1.23)

```bash
go install github.com/zricethezav/gitleaks/v8@v8.30.1
```

---

## Post-install

After installing, run:

```bash
gitleaks version
```

Expected output: `8.30.1` (or higher).

Then run `secret-scan install <path>` to wire the pre-commit hook into your repository.
