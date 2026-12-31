# Security Policy

## Penggunaan yang diizinkan

Tool dan dokumentasi ini hanya untuk:

- router milik sendiri, atau
- router pelanggan/target tempat Anda memiliki izin eksplisit sebagai teknisi/admin.

Dilarang menggunakan pada perangkat milik orang lain tanpa izin.

## Melaporkan masalah

Jika menemukan bug pada tool (mis. payload salah, fallback gagal) atau ingin melaporkan perbaikan dokumentasi, buka issue/draft di repo privat ini atau hubungi pemilik repo.

## Penanganan kredensial

- Jangan menambahkan kredensial asli (username/password admin, hash, PPPoE, ACS, PIN WPS) ke repo, issue, commit, atau log publik.
- Tool tidak menyimpan kredensial ke disk dan tidak mengirim data ke pihak ketiga; seluruh request hanya ke IP target.

## Catatan kerentanan perangkat

Kerentanan yang dimanfaatkan tool (auth bypass + command injection) adalah kerentanan perangkat/firmware, bukan bug pada tool. Mengganti kredensial tidak menambal kerentanan. Setelah menggunakan tool, pertimbangkan update firmware, menonaktifkan akses manajemen dari WAN, dan membatasi akses jaringan ke halaman admin.
