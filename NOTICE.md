# NOTICE

Proyek komunitas independen. Tidak berafiliasi dengan TOTOLINK, Realtek, atau pemilik merek lain yang disebutkan.

## Lisensi

Kode dalam repo ini dilisensikan di bawah GPL-2.0 (lihat `LICENSE`), mengikuti gaya repositori referensi.

## Inspirasi struktur

Struktur repo (wrapper executable, CLI Python, folder tests/docs, CI, changelog/security/notice) terinspirasi dari:

- https://github.com/dodyas29/tplink-wr840n-v6.20-openwrt-installer

## Referensi riset kerentanan

Referensi berikut adalah riset publik pihak ketiga yang membantu memahami keluarga firmware TOTOLINK Realtek SDK/Boa. Tidak ada kode dari pihak ketiga yang disalin ke repo ini.

- H3rmesk1t (GitHub Gists):
  - TOTOLINK N150RT V3.4.0-B20201030 - Command Injection in `/boafrm/formWsc` (localPin, peerPin, targetAPSsid).
  - TOTOLINK N150RT V3.4.0-B20201030 - Command Injection in `/boafrm/formWlSiteSurvey` (`wlanif`).
  - TOTOLINK N150RT V3.4.0-B20201030 - Stack-based Buffer Overflow in `/boafrm/formAjaxSet`, `/boafrm/formPortFw`, `/boafrm/formFilter`.
  - TOTOLINK A3002MU V1.0.0-B20230403.1455 - Authentication Bypass in `bin/boa`; Command Injection in `formWsc`.
- wyxstarry (GitHub Gist): TOTOLINK N300RT V2 V3.4.0-B20201026.2033 - command substitution via stored SSID (`formWlanSetup` -> `formSiteSurveyProfile`).
- Realtek SDK / TOTOLINK Realtek SDK advisories (sploit.tech, 2019): CVE-2019-19822 (config.dat disclosure), CVE-2019-19823 (plaintext password di APMIB), CVE-2019-19824 (`formSysCmd` RCE), CVE-2019-19825 (CAPTCHA `getSanvas`).
- CVE terkait lain: CVE-2025-34319, CVE-2026-105284, CVE-2026-158536.

## Merek

TOTOLINK, Realtek, dan merek lain adalah milik pemiliknya masing-masing. Nama tersebut hanya digunakan untuk identifikasi teknis.
