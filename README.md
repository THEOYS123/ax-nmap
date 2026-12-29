# AX NMAP TOOLKIT

**Versi:** 1.0.0  
**Platform utama:** Termux Android (Python 3.10+ dan Nmap)  
**Tujuan:** Network discovery dan pemeriksaan konfigurasi keamanan pada sistem yang Anda miliki atau yang secara jelas mengizinkan pengujian.

AX Nmap Toolkit adalah CLI modular. Pemindaian menggunakan Nmap sungguhan, hasilnya dibaca dari XML Nmap, dianalisis dengan aturan transparan, lalu diekspor ke TXT, JSON, dan HTML. Toolkit tidak melakukan eksploitasi.

> **Batas penggunaan:** daftarkan hanya host/jaringan yang Anda miliki atau yang telah memberi izin. Jangan memindai jaringan publik, sekolah/kantor, atau perangkat orang lain tanpa izin. CIDR dibatasi maksimal 16 alamat. Comprehensive scan hanya untuk satu host; hostname yang resolve ke beberapa IP ditolak pada profil ini. Semua pemindaian dari CLI memerlukan `--yes` setelah target dimasukkan ke Target Manager.

## Fitur yang sudah diimplementasikan

- **Termux setup:** `installer.sh` memasang Python dan Nmap melalui `pkg`, mencoba memasang PySocks opsional, membuat direktori data, lalu menjalankan pemeriksaan status.
- **Environment/dependency check:** versi Python, lokasi dan versi Nmap, deteksi Termux, status root, serta status paket inti. Kode inti menggunakan standard library Python; PySocks hanya opsional untuk pemeriksaan SOCKS5.
- **Target Manager:** menyimpan target berizin ke `~/.ax-nmap-toolkit/config/targets.json`. Mendukung IP, hostname FQDN, dan CIDR kecil (maksimal 16 alamat).
- **Scanner:** Quick, Standard, Comprehensive (TCP full-port, satu host), TCP, UDP, Service Enumeration, Host Discovery, dan Custom Port Scan.
- **NSE terpilih:** hanya nama skrip dari allowlist pemeriksaan konfigurasi: `ssl-cert`, `http-headers`, `ssh2-enum-algos`, `smb-protocols`, `smb2-security-mode`, dan `dns-recursion`. Tidak menggunakan kategori `intrusive`, `vuln`, exploit, brute-force, DoS, atau amplification. Skrip `ssl-enum-ciphers` sengaja tidak dijalankan karena dokumentasi Nmap mengategorikannya sebagai intrusive dan menjelaskan bahwa ia membuat banyak koneksi uji.
- **Analyzer:** mengelompokkan INFO/LOW/MEDIUM/HIGH/CRITICAL dengan bukti, confidence, dan rekomendasi. Banner versi saja tidak dianggap bukti kerentanan atau CVE.
- **HTTP/TLS checks:** melakukan HTTP `HEAD` untuk header dasar pada layanan web yang ditemukan dan TLS handshake terverifikasi untuk port HTTPS umum; analisis handshake memeriksa versi protokol, cipher yang dinegosiasikan, dan tanggal kedaluwarsa sertifikat. Hasil dapat tidak lengkap bila server memblokir `HEAD`, memakai virtual host khusus, atau sertifikat tidak cocok dengan IP.
- **Network utilities:** informasi hostname/IP/gateway lokal yang tersedia di Android, DNS A/AAAA melalui resolver sistem, reverse lookup, HTTP header check, dan TLS information.
- **Proxy Manager opsional:** import TXT, HTTP/HTTPS/SOCKS5 check, status aktif/nonaktif, latency, file `active.txt`/`inactive.txt`, random selection, enable/disable pemilihan, dan cleanup. Pemeriksaan proxy hanya menguji koneksi ke `example.com`; pengaturan proxy hanya memengaruhi fitur yang mendukung proxy, tidak diterapkan ke Nmap, dan tidak digunakan untuk menyamarkan scan. SOCKS5 memerlukan paket opsional `PySocks`.
- **History, logs, configuration, update check:** riwayat lokal, log berotasi, pengaturan timeout/port default, dan pemeriksaan endpoint update JSON HTTPS yang dikonfigurasi pengguna. Update checker bersifat read-only; tidak mengunduh atau memasang pembaruan.
- **Reports:** TXT, JSON, dan HTML dihasilkan otomatis setelah scan sukses.
- **Scan cancellation/timeouts:** `Ctrl+C` menghentikan proses Nmap secara graceful; timeout diterapkan per scan.

## Batasan Termux / Android

1. **TCP connect scan (`-sT`)** adalah mode utama dan biasanya dapat berjalan tanpa root.
2. **UDP scan (`-sU`)** membutuhkan raw-packet privilege pada kebanyakan perangkat. Toolkit akan menolak menjalankannya ketika proses tidak memiliki hak root, daripada menampilkan hasil palsu.
3. **OS detection (`-O`)** juga umumnya membutuhkan raw-packet privilege. Tanpa root, opsi ini dilewati dan dicatat.
4. Nmap versi paket Termux dan dukungan NSE dapat berbeda. Jika skrip tidak tersedia pada build Nmap, Nmap dapat memberi pesan kesalahan; cek log scan dan versi Nmap.
5. Android dapat membatasi akses ke informasi interface/gateway. `unavailable` bukan berarti jaringan tidak memiliki gateway.
6. Pemeriksaan HTTP otomatis memakai `HEAD`, bukan audit aplikasi penuh. Header yang tidak terlihat pada respons belum tentu membuktikan konfigurasi rentan.
7. Analisis adalah pemeriksaan heuristik terbatas, bukan pemindai CVE komprehensif, penetration test, atau sertifikasi keamanan.

## Instalasi di Termux

Ekstrak ZIP ke direktori yang mudah diakses. Contoh bila ZIP berada di folder Download:

```bash
termux-setup-storage
cd ~/storage/downloads
unzip AX-NMAP-TOOLKIT.zip
cd AX-NMAP-TOOLKIT
bash installer.sh
```

Jika ZIP diekstrak ke lokasi lain, sesuaikan `cd` dengan lokasi sebenarnya.

Jalankan aplikasi:

```bash
python main.py
```

Lihat perintah yang tersedia:

```bash
python main.py --help
python main.py status
```

Data runtime disimpan terpisah dari source code di:

```text
~/.ax-nmap-toolkit/
├── config/       # config.json dan targets.json
├── history/      # scans.json
├── logs/         # toolkit.log (rotating)
├── proxy/        # proxies.json, active.txt, inactive.txt
├── reports/      # laporan TXT/JSON/HTML
└── scans/        # XML dan log mentah Nmap
```

Variabel `AX_NMAP_HOME` dapat digunakan untuk memindahkan direktori data, misalnya:

```bash
export AX_NMAP_HOME="$HOME/ax-nmap-data"
```

## Quick start

### 1. Daftarkan target yang memang berizin

CLI mengharuskan pernyataan izin secara eksplisit:

```bash
python main.py target add 192.0.2.10 --label "Lab milik saya" --i-have-authorization
python main.py target list
```

`192.0.2.10` di atas hanya alamat dokumentasi untuk contoh. Ganti dengan alamat lab milik Anda.

### 2. Jalankan scan TCP standar

```bash
python main.py scan --target 192.0.2.10 --profile standard --yes
```

Quick scan:

```bash
python main.py scan --target 192.0.2.10 --profile quick --yes
```

Port kustom:

```bash
python main.py scan --target 192.0.2.10 --profile custom --ports 22,53,80,443,8000-8010 --yes
```

Tanpa NSE:

```bash
python main.py scan --target 192.0.2.10 --profile standard --no-nse --yes
```

Comprehensive scan untuk satu alamat host (gunakan IP bila hostname memiliki beberapa alamat):

```bash
python main.py scan --target 192.0.2.10 --profile comprehensive --yes
```

Comprehensive memeriksa seluruh rentang port TCP dan dapat memerlukan waktu lebih lama. Toolkit menolak target CIDR untuk profil ini.

### 3. Menu interaktif

```bash
python main.py
```

Menu menyediakan status, Target Manager, Automated Scan, History, Reports, Proxy Manager, Network Information, DNS Lookup, Configuration Manager, dan Update Checker.

## Contoh perintah pendukung

```bash
# Informasi perangkat dan dependensi
python main.py status

# Riwayat scan
python main.py history

# Informasi jaringan lokal dan DNS
python main.py network
python main.py dns example.com

# Pemeriksaan manual (target harus terdaftar di Target Manager)
python main.py headers --target 192.0.2.10 --port 443 --scheme https
python main.py ssl --target 192.0.2.10 --port 443

# Proxy manager
python main.py proxy import proxies.txt
python main.py proxy check
python main.py proxy list
python main.py proxy enable
python main.py proxy pick
python main.py proxy disable
python main.py proxy clean --yes

# Ubah pengaturan scan
python main.py config --set default_ports 1-2048
python main.py config --set scan_timeout_seconds 1200
```

Format file `proxies.txt` adalah satu URL per baris. Baris kosong dan komentar dengan `#` diabaikan. Format yang diterima: `http://host:port`, `https://host:port`, `socks5://host:port`, `socks5h://host:port`. Kredensial yang ditanam di URL ditolak dan tidak disimpan.

### Update checker

Secara default update checker menyatakan endpoint belum dikonfigurasi. Untuk mengaktifkannya, isi `release_api_url` pada `~/.ax-nmap-toolkit/config/config.json` dengan URL HTTPS yang mengembalikan JSON berisi `tag_name` atau `version`, misalnya:

```json
{"tag_name": "v1.0.1"}
```

Kemudian jalankan `python main.py update-check`. Toolkit hanya membandingkan versi; verifikasi dan pemasangan update dilakukan manual.

## Struktur proyek

```text
AX-NMAP-TOOLKIT/
├── ax_nmap/
│   ├── core/          # config, paths, logger, system, targets, validation
│   ├── network/       # network, DNS, HTTP header, TLS helpers
│   ├── proxy/         # proxy import/check/list/pick/cleanup
│   ├── reports/       # TXT/JSON/HTML report generator
│   └── scanner/       # Nmap engine, XML parser, risk analyzer
├── config/            # contoh konfigurasi awal (tanpa target terdaftar)
├── tests/             # unit tests
├── main.py            # entry point
├── installer.sh       # installer Termux
├── requirements.txt   # PySocks opsional
└── README.md
```

## Pengujian

Jalankan dari direktori proyek:

```bash
python -m unittest discover -s tests -v
python -m compileall -q ax_nmap main.py
```

Saat paket dibuat, **16 unit test otomatis lulus**. Cakupannya meliputi validasi target/CIDR/port/proxy, parsing XML dan agregat status port Nmap, analisis indikator risiko, ekspor tiga format laporan, konfigurasi/target manager, proxy import/check/selection, batas resolusi hostname, serta eksekusi scanner melalui executable Nmap tiruan. Test tersebut tidak melakukan pemindaian jaringan nyata. Uji scan sesungguhnya hanya pada lab yang Anda miliki/diizinkan, setelah Nmap terpasang.

## Keamanan dan privasi

- Perintah eksternal dibuat sebagai daftar argumen `subprocess`, bukan string shell yang mengandung input pengguna.
- Input target dan port divalidasi sebelum diteruskan ke Nmap.
- Target harus lebih dulu dimasukkan ke Target Manager.
- Tidak ada credential proxy URL yang disimpan.
- Output scan dan log disimpan lokal; jangan bagikan laporan tanpa memeriksa kemungkinan adanya hostname/IP internal.
- Tidak ada database eksternal, API berbayar, atau layanan cloud yang diwajibkan.
