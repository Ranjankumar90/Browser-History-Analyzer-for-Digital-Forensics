#!/usr/bin/env python3
"""
Simple Incognito History Checker
Checks for incognito browsing artifacts without complex file operations
"""

import subprocess
import os
import re
from pathlib import Path
from datetime import datetime

def check_dns_cache():
    """Check Windows DNS cache for recent domains"""
    print("🔍 Checking DNS Cache...")
    try:
        result = subprocess.run(["ipconfig", "/displaydns"], 
                              capture_output=True, text=True, timeout=10)
        if result.returncode == 0:
            domains = []
            for line in result.stdout.splitlines():
                if "Record Name" in line:
                    domain = line.split(":")[-1].strip()
                    if domain and domain != "localhost":
                        domains.append(domain)
            
            if domains:
                print(f"✅ Found {len(domains)} domains in DNS cache:")
                for domain in domains[:20]:  # Show first 20
                    print(f"   • {domain}")
                if len(domains) > 20:
                    print(f"   ... and {len(domains) - 20} more")
                return domains
            else:
                print("❌ No domains found in DNS cache")
        else:
            print("❌ Could not access DNS cache")
    except Exception as e:
        print(f"❌ Error checking DNS cache: {e}")
    return []

def check_chrome_cache():
    """Check Chrome cache directories for URLs"""
    print("\n🔍 Checking Chrome Cache...")
    home = Path.home()
    chrome_paths = [
        home / "AppData/Local/Google/Chrome/User Data/Default/Cache",
        home / "AppData/Local/Google/Chrome/User Data/Profile 1/Cache",
        home / "AppData/Local/Google/Chrome/User Data/Default/Code Cache",
        home / "AppData/Local/Google/Chrome/User Data/Profile 1/Code Cache",
    ]
    
    url_pattern = re.compile(rb"https?://[^\s\"'<>{}\|\^\[\]`\\]+", re.IGNORECASE)
    found_urls = []
    
    for cache_path in chrome_paths:
        if cache_path.exists():
            print(f"   Checking: {cache_path}")
            try:
                # Check a few files in the cache
                count = 0
                for file_path in cache_path.iterdir():
                    if file_path.is_file() and count < 10:  # Limit to 10 files
                        try:
                            with open(file_path, "rb") as f:
                                data = f.read(1024 * 1024)  # Read 1MB max
                                for match in url_pattern.finditer(data):
                                    url = match.group(0).decode("utf-8", errors="ignore")
                                    if url not in found_urls:
                                        found_urls.append(url)
                        except Exception:
                            pass
                        count += 1
            except Exception as e:
                print(f"   Error accessing {cache_path}: {e}")
    
    if found_urls:
        print(f"✅ Found {len(found_urls)} URLs in Chrome cache:")
        for url in found_urls[:15]:  # Show first 15
            print(f"   • {url}")
        if len(found_urls) > 15:
            print(f"   ... and {len(found_urls) - 15} more")
    else:
        print("❌ No URLs found in Chrome cache")
    
    return found_urls

def check_chrome_running():
    """Check if Chrome is currently running"""
    try:
        result = subprocess.run(["tasklist", "/FI", "IMAGENAME eq chrome.exe"], 
                              capture_output=True, text=True, timeout=5)
        return "chrome.exe" in result.stdout
    except Exception:
        return False

def save_report(dns_domains, cache_urls, filename="incognito_report.txt"):
    """Save detailed report to file"""
    with open(filename, "w", encoding="utf-8") as f:
        f.write("=" * 60 + "\n")
        f.write("🔍 INCOGNITO HISTORY CHECKER REPORT\n")
        f.write("=" * 60 + "\n")
        f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        
        f.write(f"DNS Cache Domains Found: {len(dns_domains)}\n")
        f.write("-" * 40 + "\n")
        for domain in dns_domains:
            f.write(f"{domain}\n")
        
        f.write(f"\nChrome Cache URLs Found: {len(cache_urls)}\n")
        f.write("-" * 40 + "\n")
        for url in cache_urls:
            f.write(f"{url}\n")
        
        f.write("\n" + "=" * 60 + "\n")
        f.write("ANALYSIS NOTES\n")
        f.write("=" * 60 + "\n")
        f.write("• DNS cache shows domains your computer has looked up\n")
        f.write("• Chrome cache may contain URLs from recent browsing\n")
        f.write("• These are side artifacts, not complete history\n")
        f.write("• Incognito mode doesn't save to History database\n")
        f.write("• Cache artifacts may persist even after incognito close\n")
    
    print(f"📄 Detailed report saved to: {filename}")

def main():
    print("=" * 60)
    print("🔍 INCOGNITO HISTORY CHECKER")
    print("=" * 60)
    print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print()
    
    # Check if Chrome is running
    if check_chrome_running():
        print("⚠️  Chrome is currently running")
        print("   Some cache files may be locked")
        print("   For best results, close Chrome first")
        print()
    
    # Check DNS cache
    dns_domains = check_dns_cache()
    
    # Check Chrome cache
    cache_urls = check_chrome_cache()
    
    # Summary
    print("\n" + "=" * 60)
    print("📊 SUMMARY")
    print("=" * 60)
    print(f"DNS Cache Domains: {len(dns_domains)}")
    print(f"Chrome Cache URLs: {len(cache_urls)}")
    
    if dns_domains or cache_urls:
        print("\n✅ Potential incognito artifacts found!")
        print("   These may indicate recent browsing activity")
        print("   Note: This is not definitive proof of specific visits")
    else:
        print("\n❌ No incognito artifacts found")
        print("   This could mean:")
        print("   - No recent browsing activity")
        print("   - Cache was cleared")
        print("   - Incognito windows were closed properly")
    
    # Save detailed report
    save_report(dns_domains, cache_urls)
    
    print("\n💡 Tips:")
    print("   - DNS cache shows domains your computer has looked up")
    print("   - Chrome cache may contain URLs from recent browsing")
    print("   - These are side artifacts, not complete history")
    print("   - For complete analysis, use the full bha.py tool")

if __name__ == "__main__":
    main() 