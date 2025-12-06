# 🔒 Network Security Scanner

**Desktop GUI Application** for network scanning and security assessment.

![Features](https://img.shields.io/badge/GUI-Tkinter-blue)
![Python](https://img.shields.io/badge/python-3.8%2B-green)
![License](https://img.shields.io/badge/license-MIT-green)

**Made by Aakash Sapkota** 🚀

## ⚠️ Ethical Use Only

**Only scan networks you own or have permission to test.** Unauthorized scanning may be illegal.

## ✨ Features

- 🖥️ **Easy-to-use Desktop GUI** (no command line needed!)
- 🔍 **Port Scanning** (TCP/UDP/SYN)
- 🔎 **Service Detection** (Nmap integration)
- 💻 **OS Fingerprinting**
- 🔐 **CVE Vulnerability Checking** (NVD Database)
- 📄 **PDF & HTML Reports**
- ⚡ **Multi-threaded Scanning**
- 📊 **Real-time Progress Display**

## 🚀 Quick Start

### 1. Install (One-Time Setup)

```bash
./setup.sh
```

This installs all dependencies globally.

### 2. Launch GUI

```bash
./run
```

Or directly:
```bash
python3 gui.py
```

That's it! The GUI will open and you can start scanning.

## 📸 How to Use

1. **Enter Target**: IP address, hostname, or CIDR range (e.g., 192.168.1.1)
2. **Select Profile**: 
   - Quick (20 common ports) - Fast
   - Normal (ports 1-1024) - Standard
   - Comprehensive (all 65535 ports) - Thorough
3. **Optional Settings**:
   - Custom ports (e.g., 80,443,8080)
   - Vulnerability check
   - OS detection (requires sudo)
   - Generate reports (PDF/HTML)
   - Adjust threads for speed
4. **Click "Start Scan"**
5. **View Results** in real-time
6. **Open Reports** from the reports folder

## 📋 Requirements

- Python 3.8+
- Nmap
- Linux (Ubuntu/Debian/Kali recommended)

All Python dependencies installed automatically by `setup.sh`

## 🎯 Scan Profiles

| Profile | Ports | Speed | Best For |
|---------|-------|-------|----------|
| Quick | 20 common | ⚡ Fast (seconds) | Quick checks |
| Normal | 1-1024 | ⏱️ Medium (minutes) | Standard scans |
| Comprehensive | 1-65535 | 🐌 Slow (hours) | Full audits |

## 📁 Output

- **Reports**: `reports/output/` folder
- **Logs**: `logs/` folder
- **CVE Cache**: `cve_cache/` folder

Click "Open Reports Folder" button in GUI to view generated reports.

## 🔧 Advanced: CLI Mode

If you prefer command line:

```bash
python3 main.py --target 192.168.1.1 --profile quick
python3 main.py --target 192.168.1.1 --profile normal --vuln-check --report pdf html
python3 main.py --help
```

## 🐛 Troubleshooting

**GUI doesn't open:**
```bash
# Install tkinter if missing
sudo apt install python3-tk
```

**Permission denied:**
```bash
chmod +x run setup.sh
```

**OS detection not working:**
```bash
# Requires root privileges
sudo python3 gui.py
```

**Dependencies not installed:**
```bash
./setup.sh
```

## 📦 For Users

This is **free and open source**! 

To use:
1. Download/clone this repository
2. Run `./setup.sh` (installs Nmap, Python packages, GUI support)
3. Run `./run` to launch the GUI
4. Start scanning your own networks!

## 🤝 Contributing

Contributions welcome! Feel free to:
- Report bugs
- Suggest features
- Submit pull requests

## 📝 License

MIT License - Free to use, modify, and distribute.

See [LICENSE](LICENSE) file for details.

## 👨‍💻 Author

**Aakash Sapkota**

Created with ❤️ for the security community

## ⚖️ Legal Disclaimer

For educational and ethical security testing only. Use responsibly and legally. Only scan systems you own or have permission to test.

---

**Star ⭐ this repo if you find it useful!**

**Use ethically. Scan responsibly.**
