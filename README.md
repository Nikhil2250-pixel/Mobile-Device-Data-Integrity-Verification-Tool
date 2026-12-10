# Forensic Shield

### Mobile Device Data Integrity Verification Tool

Verdant Edition - V8.5.1

## Overview
Forensic Shield is a hardware-assisted digital forensic
application that verifies evidence integrity using
Python, ESP32-S3 and SHA-256 hashing.

## Features
- Independent dual SHA-256 verification
- Evidence modification detection
- Investigation case management
- Tamper-evident chain of custody
- Mobile evidence timeline
- Real-time transfer monitoring
- PDF and CSV report generation
- Standalone Windows application
- Synthetic mobile evidence acquisition

## Technologies Used
- Python
- ESP32-S3
- Arduino IDE
- SHA-256
- USB Serial Communication
- ReportLab
- PyInstaller

## Hardware Requirements
- ESP32-S3 development board
- USB data cable
- Windows computer

## Installation

Install the required dependencies:

    python -m pip install -r requirements.txt

Launch the application:

    python forensic_shield_v8_5_1.py

## Hardware Configuration
- Serial port: COM12 (change according to your system)
- Baud rate: 921600

## Experimental Results

| Parameter | Original | Modified |
|---|---:|---:|
| Total evidence | 11 | 11 |
| Verified | 11 | 10 |
| Modified | 0 | 1 |
| Integrity score | 100% | 90.91% |

The prototype successfully detected a modification
in a WhatsApp evidence file.

## Limitations
- Tested using synthetic mobile evidence.
- Direct physical mobile acquisition is not implemented.
- Hardware verification requires compatible ESP32 firmware.
- Baseline hashes must be securely preserved.

## Author
Nikhil A

Academic project in Digital Forensics and Information Security.
