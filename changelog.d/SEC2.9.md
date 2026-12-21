### Security

- `orjson` is no longer installed. Four advisories were published against it on 8 and 10 December 2026 (PYSEC-2026-4403 to 4406: wrong keys after a hash collision, two heap overflows in `dumps`, a use-after-free in `loads`) and no fixed release exists. LG-SOTF never imported it; three LangChain packages did, and their next releases use Trail of Bits' patched fork `meteorjson` 3.13.0 instead: `langgraph-checkpoint-postgres` 3.3.0, `langgraph-sdk` 0.4.16 and `langsmith` 0.16.11.
- `filelock` 4.3.0 in the development and CI tool locks (30 advisories against 4.2.9, about lock files another local user can swap or remove). It is not in the product image.
- The backend image is built on the `python:3.11-slim` digest of 19 December 2026 (Debian 13.8, Python 3.11.18). It has no fixable critical or high finding, so its three exceptions are gone: CVE-2026-76844 and CVE-2026-85091 (zlib) and CVE-2026-124851 (libzstd).
- The frontend image keeps its runtime base: `nginxinc/nginx-unprivileged:1.31-alpine-slim` has not been rebuilt since 19 October 2026, so the pinned digest is still the newest. Seven CVEs that Alpine has fixed since then are open in it. Each was checked against the image and does not affect it; each has a `not_affected` statement in `security/vex.json` (shipped with a release as the OpenVEX asset) and a `.trivyignore` entry that expires on 20 January 2027: CVE-2026-85091 (zlib), CVE-2026-107891 (musl), CVE-2026-107494 and CVE-2026-124709 (OpenSSL's QUIC stack), CVE-2026-124747, CVE-2026-140044 and CVE-2026-38754 (busybox). The build stage moves to the `node:22-alpine` digest of 16 December 2026.

### Fixed

- Case page: the links in "What the case touches" and in "Linked by the safety net" keep 24 px between them (WCAG 2.5.8, target size) also when the decision bar at the bottom of the window covers part of one. The rows are 8 px taller.
