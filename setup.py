#!/usr/bin/env python3
"""
Setup script for Browser History Analyzer
"""

from setuptools import setup, find_packages
import os

# Read the README file
def read_readme():
    with open("README.md", "r", encoding="utf-8") as fh:
        return fh.read()

# Read requirements
def read_requirements():
    with open("requirements.txt", "r", encoding="utf-8") as fh:
        return [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="browser-history-analyzer",
    version="1.0.0",
    author="Your Name",
    author_email="your.email@example.com",
    description="A powerful digital forensics tool for analyzing browser history and detecting incognito artifacts",
    long_description=read_readme(),
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/browser-history-analyzer",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Intended Audience :: Legal Industry",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Topic :: Security",
        "Topic :: System :: Monitoring",
        "Topic :: Utilities",
    ],
    python_requires=">=3.7",
    install_requires=read_requirements(),
    entry_points={
        "console_scripts": [
            "bha=bha:main",
            "incognito-check=incognito_check:main",
        ],
    },
    keywords="forensics, browser, history, incognito, security, privacy, digital-forensics",
    project_urls={
        "Bug Reports": "https://github.com/yourusername/browser-history-analyzer/issues",
        "Source": "https://github.com/yourusername/browser-history-analyzer",
        "Documentation": "https://github.com/yourusername/browser-history-analyzer/wiki",
    },
) 