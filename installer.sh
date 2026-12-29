#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -z "${PREFIX:-}" || "${PREFIX}" != /data/data/com.termux* ]]; then
  echo "[!] Lingkungan Termux tidak terdeteksi. Installer ini ditujukan untuk Termux Android."
  echo "    Pada Termux, jalankan: bash installer.sh"
  exit 1
fi

if ! command -v pkg >/dev/null 2>&1; then
  echo "[!] Perintah pkg tidak ditemukan. Pastikan Termux berasal dari sumber resmi dan sudah diperbarui."
  exit 1
fi

echo "[1/4] Memperbarui daftar paket Termux..."
pkg update -y

echo "[2/4] Memasang Python dan Nmap..."
pkg install -y python nmap
if ! python -c "import socks" >/dev/null 2>&1; then
  echo "[!] Memasang PySocks opsional untuk pemeriksaan proxy SOCKS5..."
  python -m pip install PySocks || echo "[!] PySocks tidak berhasil dipasang; fitur SOCKS5 checker akan nonaktif, fitur lain tetap berjalan."
fi

echo "[3/4] Menyiapkan direktori data lokal..."
mkdir -p "$HOME/.ax-nmap-toolkit"/{config,reports,scans,history,logs,proxy}

echo "[4/4] Memeriksa instalasi..."
python --version
if ! python -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
  echo "[!] AX Nmap Toolkit membutuhkan Python 3.10 atau lebih baru."
  exit 1
fi
nmap --version | head -n 1
cd "$PROJECT_DIR"
python main.py status

echo
echo "Instalasi selesai. Jalankan:"
echo "  cd \"$PROJECT_DIR\""
echo "  python main.py"
echo
echo "Catatan: pemindaian UDP dan OS detection Nmap umumnya memerlukan raw-packet/root; fitur TCP connect scan dapat digunakan tanpa root."
