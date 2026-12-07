# Vulnerabilities Reference
The repository includes a list of vulnerabilities I discovered, along with further information about each for future reference.
All the vulnerabilities are part of a research effort focused on open-source projects that provide value to users.

## Index

| Project | Report | Bugs | Status |
|---|---|---|---|
| FFmpeg | [Extradata padding issues](./FFmpeg/ExtradataPadding) | 3 heap OOB reads | Fixed; CVE-2026-52295, CVE-2026-52296, CVE-2026-52297 |
| FFmpeg | [Dolby Vision RPU, arnndn and XPSNR](./FFmpeg/DolbyVision-Arnndn-Xpsnr) | 6 (incl. a heap OOB write) | Fixed in 8.1.3 / 9.0.1; CVE requests pending |
| SQLite | [CLI --safe bypass, zipfile overflow, vec1 SQL injection](./SQLite/CliSafe-Zipfile-Vec1) | 3 | Fixed on trunk (2026-12-07); CVE requests pending |
