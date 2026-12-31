# Changelog

## 1.0.0 - 2026-12-31

Rilis awal.

- CLI `totolink-reset` (wrapper) + `totolink_reset.py` (stdlib Python 3.8+).
- Menanyakan IP tujuan saat dijalankan, lalu membuat otomatis username & password admin baru.
- Reset kredensial via auth bypass `/login.htm/../boafrm/formWsc` + command injection `localPin`.
- Mengubah `USER_NAME`, `USER_PASSWORD`, `DEF_USER_NAME`, `DEF_USER_PASSWORD`.
- Verifikasi login otomatis via API `formLogin`; fallback `sessionCheck` untuk HTTP 403.
- Opsi `--wps-pin`, `--dry-run`, `--quiet`, `--username`, `--password`, `--timeout`, `--wait`, `--version`.
- Unit test (termasuk fake router untuk alur fresh & fallback) dan CI GitHub Actions.
- Dokumentasi: `README.md`, `docs/AI-GUIDE.md`, `docs/FINDINGS.md`, `docs/FLOW.md`.
- Diuji end-to-end pada TOTOLINK N355RT-Ad V1.0.0-B20230804.1835.
