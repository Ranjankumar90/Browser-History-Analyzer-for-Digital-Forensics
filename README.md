# 🔍 Browser History Analyzer (BHA) - Digital Forensics Tool

A powerful Python-based digital forensics tool for analyzing browser history, detecting incognito artifacts, and recovering deleted browsing data. Perfect for cybersecurity professionals, digital forensics investigators, and privacy-conscious users.

## 🌟 Features

### 🔥 Core Capabilities
- **Chrome & Firefox History Analysis** - Extract URLs, titles, timestamps
- **Incognito Artifact Detection** - Find traces of private browsing
- **Deleted Data Recovery** - Carve deleted URLs from SQLite databases
- **Time-Based Reporting** - Group results by hour/day/week
- **Cross-Platform Support** - Windows, macOS, Linux
- **Forensic-Grade** - Read-only analysis with evidence preservation

### 🆕 Advanced Features (July 2025)
- **DNS Cache Analysis** - Extract domain lookups from system cache
- **Chrome Cache Carving** - Recover URLs from browser cache files
- **Archived History Processing** - Analyze older history databases
- **Service Worker Artifacts** - Detect PWA and service worker traces
- **Time-Grouped Reports** - Chronological analysis with visual grouping

## 📋 Requirements

### System Requirements
- **Python 3.7+** (Python 3.13 recommended)
- **Windows 10/11** (primary support)
- **macOS 10.14+** (limited support)
- **Linux** (Ubuntu 18.04+, limited support)

### Python Dependencies
```bash
pip install python-dateutil tabulate pandas pdfkit
```

**Optional Dependencies:**
- `pandas` - Enhanced data analysis
- `pdfkit` - PDF report generation (requires wkhtmltopdf)

## 🚀 Quick Start

### 1. Clone the Repository
```bash
git clone https://github.com/yourusername/browser-history-analyzer.git
cd browser-history-analyzer
```

### 2. Install Dependencies
```bash
pip install python-dateutil tabulate
```

### 3. Run Basic Analysis
```bash
python incognito_check.py
```

## 📖 Usage Guide

### 🔍 Quick Incognito Check (Recommended)
```bash
python incognito_check.py
```
**What it does:**
- Checks DNS cache for recent domain lookups
- Scans Chrome cache for URL artifacts
- Works even with Chrome running
- Generates `incognito_report.txt`

### 🕵️ Advanced Browser Analysis
```bash
python bha.py --all
```
**What it does:**
- Extracts complete browser history
- Analyzes all Chrome/Firefox profiles
- Generates HTML and PDF reports
- Preserves evidence copies

### 🕐 Time-Based Analysis
```bash
# Daily grouping (default)
python bha.py --time-group day --html daily_report.html

# Hourly grouping
python bha.py --time-group hour --html hourly_report.html

# Weekly grouping
python bha.py --time-group week --html weekly_report.html
```

### 🔍 Incognito Artifact Detection
```bash
# Basic incognito sweep
python bha.py --try-incognito-artifacts --html incognito_report.html

# With deleted data recovery
python bha.py --try-incognito-artifacts --carve-deleted --html complete_report.html

# Incognito-only mode (no file copying)
python bha.py --incognito-only --html incognito_only.html
```

### 🎯 Filtered Analysis
```bash
# Filter by domain
python bha.py --domain google.com --html google_activity.html

# Filter by keyword
python bha.py --keyword login --html login_activity.html

# Filter by date range
python bha.py --since "2025-08-01" --until "2025-08-14" --html august_activity.html

# Combined filters
python bha.py --domain facebook.com --keyword password --since "2025-08-14" --html facebook_security.html
```

### 📊 Export Options
```bash
# Export to CSV
python bha.py --csv visits.csv --csv-downloads downloads.csv

# Export incognito artifacts
python bha.py --try-incognito-artifacts --csv-incognito incognito_artifacts.csv

# Export carved data
python bha.py --carve-deleted --csv-carved carved_urls.csv

# Generate PDF report
python bha.py --pdf forensic_report.pdf
```

## 🛠️ Command Line Options

### Basic Options
| Option | Description | Example |
|--------|-------------|---------|
| `--all` | Analyze all profiles | `python bha.py --all` |
| `--domain` | Filter by domain | `--domain google.com` |
| `--keyword` | Filter by keyword | `--keyword login` |
| `--since` | Start date | `--since "2025-08-01 00:00"` |
| `--until` | End date | `--until "2025-08-14 23:59"` |

### Output Options
| Option | Description | Example |
|--------|-------------|---------|
| `--html` | HTML report | `--html report.html` |
| `--pdf` | PDF report | `--pdf report.pdf` |
| `--csv` | Visits CSV | `--csv visits.csv` |
| `--csv-downloads` | Downloads CSV | `--csv-downloads downloads.csv` |
| `--csv-carved` | Carved URLs CSV | `--csv-carved carved.csv` |
| `--csv-incognito` | Incognito artifacts CSV | `--csv-incognito incognito.csv` |

### Analysis Options
| Option | Description | Example |
|--------|-------------|---------|
| `--carve-deleted` | Recover deleted URLs | `--carve-deleted` |
| `--try-incognito-artifacts` | Detect incognito traces | `--try-incognito-artifacts` |
| `--incognito-only` | Incognito-only mode | `--incognito-only` |
| `--time-group` | Time grouping | `--time-group hour` |

## 📁 Output Structure

### Generated Files
```
evidence/
├── 20250814_123456/           # Timestamped evidence directory
│   ├── report.html            # Main HTML report
│   ├── report.pdf             # PDF report (if wkhtmltopdf available)
│   ├── History_1234567890     # Copied Chrome history
│   ├── cache_copies/          # Cache file copies
│   └── chrome/                # Chrome profile data
│       ├── Default/           # Default profile
│       └── Profile 1/         # Additional profiles
```

### Report Contents
- **Visited URLs** - Complete browsing history
- **Downloads** - File download records
- **Carved Deleted History** - Recovered deleted URLs
- **Incognito Side Artifacts** - DNS cache, cache traces
- **Time-Based Analysis** - Chronological grouping
- **Forensic Notes** - Analysis methodology

## 🔧 Troubleshooting

### Common Issues

#### Permission Errors
```bash
# Problem: "Permission denied" errors
# Solution: Close Chrome completely before running
# 1. Right-click Chrome → Exit
# 2. Wait 10 seconds
# 3. Run analysis again
```

#### Python Not Found
```bash
# Problem: "Python was not found"
# Solution: Use full path
C:\Users\YourUsername\AppData\Local\Programs\Python\Python313\python.exe bha.py
```

#### Missing Dependencies
```bash
# Problem: "ModuleNotFoundError"
# Solution: Install dependencies
pip install python-dateutil tabulate pandas
```

#### Chrome Locked Files
```bash
# Problem: Files locked by Chrome
# Solution: Use incognito-only mode
python bha.py --incognito-only --html report.html
```

### Performance Tips
- **Close browsers** before analysis for best results
- **Use `--incognito-only`** for quick checks
- **Limit time ranges** for large datasets
- **Use SSD storage** for faster file operations

## 🔒 Privacy & Security

### Data Handling
- **Read-only analysis** - Original files never modified
- **Evidence preservation** - Timestamped copies created
- **Local processing** - No data sent to external servers
- **Forensic integrity** - Maintains chain of custody

### Privacy Considerations
- **Personal data** - Reports may contain sensitive information
- **Secure storage** - Store reports in encrypted locations
- **Access control** - Limit who can access analysis results
- **Data retention** - Implement appropriate retention policies

## 📚 Use Cases

### 🕵️ Digital Forensics
- **Incident response** - Analyze compromised systems
- **Legal investigations** - Gather digital evidence
- **Compliance audits** - Verify policy adherence
- **Security assessments** - Identify unauthorized access

### 🔍 Privacy Analysis
- **Personal privacy** - Check your own browsing traces
- **Parental monitoring** - Monitor children's online activity
- **Employee monitoring** - Corporate policy enforcement
- **Data breach analysis** - Identify compromised accounts

### 🛡️ Security Research
- **Threat hunting** - Identify malicious activity
- **Malware analysis** - Track command & control traffic
- **Phishing detection** - Identify suspicious domains
- **Incident reconstruction** - Timeline analysis

## 🤝 Contributing

### Development Setup
```bash
# Clone repository
git clone https://github.com/yourusername/browser-history-analyzer.git
cd browser-history-analyzer

# Install development dependencies
pip install -r requirements-dev.txt

# Run tests
python -m pytest tests/
```

### Code Style
- Follow PEP 8 guidelines
- Use type hints
- Add docstrings to functions
- Include error handling

### Pull Request Process
1. Fork the repository
2. Create feature branch
3. Make changes with tests
4. Submit pull request
5. Wait for review

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## ⚠️ Disclaimer

**Legal Notice:**
- This tool is for **educational and authorized forensic purposes only**
- Users are responsible for complying with local laws and regulations
- Always obtain proper authorization before analyzing systems
- Respect privacy rights and data protection laws

**Technical Notice:**
- Results are **best-effort** and may not be 100% accurate
- Incognito detection relies on side artifacts, not definitive proof
- Always corroborate findings with additional evidence
- Tool performance depends on system configuration and browser settings

## 📞 Support

### Getting Help
- **Issues:** [GitHub Issues](https://github.com/yourusername/browser-history-analyzer/issues)
- **Discussions:** [GitHub Discussions](https://github.com/yourusername/browser-history-analyzer/discussions)
- **Wiki:** [Project Wiki](https://github.com/yourusername/browser-history-analyzer/wiki)

### Documentation
- **User Guide:** [docs/user-guide.md](docs/user-guide.md)
- **API Reference:** [docs/api.md](docs/api.md)
- **Forensic Guide:** [docs/forensic-guide.md](docs/forensic-guide.md)

## 🙏 Acknowledgments

- **SQLite** - Database analysis capabilities
- **Python Community** - Excellent libraries and tools
- **Digital Forensics Community** - Methodology and best practices
- **Open Source Contributors** - Code improvements and bug fixes

---

**⭐ Star this repository if you find it useful!**

**🔗 Share with colleagues who might benefit from this tool!**

**📧 Contact:** your.email@example.com "# Browser-History-Analyzer-for-Digital-Forensics" 
