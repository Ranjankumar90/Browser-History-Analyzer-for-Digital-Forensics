# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2025-08-14

### Added
- **Initial release** of Browser History Analyzer
- **Chrome & Firefox history extraction** with URL, title, and timestamp data
- **Incognito artifact detection** via DNS cache and Chrome cache analysis
- **Deleted data recovery** through SQLite database carving
- **Time-based reporting** with hourly, daily, and weekly grouping
- **Cross-platform support** for Windows, macOS, and Linux
- **Forensic-grade analysis** with read-only evidence preservation
- **Multiple output formats** including HTML, PDF, and CSV
- **Advanced filtering** by domain, keyword, and date range
- **Service worker artifact detection** for PWA analysis
- **Archived history processing** for older browser data
- **Simple incognito checker** (`incognito_check.py`) for quick analysis

### Features
- **DNS Cache Analysis**: Extract domain lookups from system cache
- **Chrome Cache Carving**: Recover URLs from browser cache files
- **Time-Grouped Reports**: Chronological analysis with visual grouping
- **Evidence Preservation**: Timestamped copies with forensic integrity
- **Permission Handling**: Graceful handling of locked browser files
- **Error Recovery**: Robust error handling and fallback mechanisms

### Technical
- **Python 3.7+ compatibility** with modern type hints
- **Modular architecture** for easy extension and maintenance
- **Comprehensive error handling** with detailed logging
- **Memory-efficient processing** for large datasets
- **Cross-platform path handling** for different operating systems

### Documentation
- **Comprehensive README** with usage examples and troubleshooting
- **Command-line help** with detailed option descriptions
- **Forensic methodology** documentation
- **Privacy and security** considerations
- **Legal disclaimers** and usage guidelines

## [0.9.0] - 2025-07-15

### Added
- **Beta version** with core functionality
- **Basic browser history extraction**
- **Simple incognito detection**
- **HTML report generation**

### Changed
- **Improved error handling**
- **Better file permission management**
- **Enhanced documentation**

## [0.8.0] - 2025-07-01

### Added
- **Initial development version**
- **Proof of concept** for browser history analysis
- **Basic Chrome history extraction**

---

## Future Plans

### Planned for v1.1.0
- **Edge browser support**
- **Safari browser support** (macOS)
- **Enhanced timezone handling**
- **Batch processing** for multiple systems
- **API interface** for integration with other tools

### Planned for v1.2.0
- **Mobile browser analysis** (Android/iOS)
- **Cloud storage integration**
- **Real-time monitoring** capabilities
- **Advanced pattern recognition**
- **Machine learning** for anomaly detection

### Planned for v2.0.0
- **Web interface** for easier analysis
- **Database backend** for large-scale analysis
- **Collaborative features** for team investigations
- **Advanced visualization** and reporting
- **Integration with forensic frameworks** 