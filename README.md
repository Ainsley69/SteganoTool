# Image and Audio Steganography Tool with Automated Robustness Testing


A Python-based steganography application designed to securely hide confidential files inside digital media using Least Significant Bit (LSB) steganography and AES encryption.

The project focuses on improving data confidentiality, integrity, and software security through cryptographic protection and automated robustness testing.

## Features

### 1. Data Hiding
- Hide secret files inside supported cover media.
- Uses Least Significant Bit (LSB) steganography.
- Custom payload header for identifying embedded data.
- Displays available embedding capacity.

### 2. Data Encryption
- AES-256-GCM encryption for confidentiality and authentication.
- Scrypt key derivation to generate AES encryption keys.
- Random salt and nonce generation.
- SHA-256 hashing for file integrity verification.

### 3. Extraction
- Extract hidden payloads from stego media.
- Passphrase-based decryption.
- Header validation.
- Authentication and integrity verification.
- Prevents saving corrupted or unauthenticated extracted data.

### 4. Automated Robustness Testing
- Tests the resilience of embedded data against media modifications.
- Evaluates extraction success and failure.
- Identifies payload corruption.
- Displays test results for analysis.

### 5. Media Analysis
- Calculates available embedding capacity.
- Compares original and stego media.
- Supports quality evaluation using PSNR and other relevant metrics.

### 6. Software Security
- Digital signature verification for packaged executables.
- Designed to help detect executable tampering.
- Additional access-control and device-binding features are planned.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| NumPy | Binary and array processing |
| Pillow (PIL) | Image processing |
| Cryptography | AES-GCM and Scrypt |
| Matplotlib | Result visualization |
| PyInstaller | Application packaging |
| SignTool | Digital code signing |

## Installation

### Requirements
- Windows 10/11
- Python 3.10 or later
- pip

### 1. Clone the repository

```bash
git clone https://github.com/Ainsley69/StegtoolFYP.git
```

### 2. Navigate to the project folder

```bash
cd StegtoolFYP
```

### 3. Install dependencies

```bash
pip install numpy pillow cryptography matplotlib
```

Install any additional dependencies required by the GUI if applicable.

## Building the Application

The project includes a PowerShell build script using PyInstaller.

Run PowerShell from the project directory:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\build.ps1
```

The build script generates:

- CLI: `dist/stegtool/stegtool.exe`
- GUI: `dist/stegtool-gui/stegtool-gui.exe` (if the Python Tcl/Tk runtime is available).

## Security Considerations

- AES-GCM provides authenticated encryption.
- Scrypt increases the computational cost of password guessing.
- SHA-256 supports integrity verification.
- Random salts and nonces are used during encryption.
- LSB embedding does not guarantee resistance against image processing or steganalysis.
- Digital signatures help detect modifications to signed application files.

## Project Purpose

This project is developed as part of a Final Year Project (FYP) to explore the combination of steganography, cryptography, and security testing.

Its objective is to provide a practical application for protecting confidential information while evaluating the reliability of hidden data under different modification scenarios.

## Disclaimer

This application is developed for academic, educational, and research purposes.

Users are responsible for ensuring that they have permission to process the media and files used with this application.

## Author

**Ainsley69**

GitHub: https://github.com/Ainsley69/StegtoolFYP
