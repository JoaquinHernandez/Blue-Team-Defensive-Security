# Ransomware Canary File Deployer

<img width="1024" height="572" alt="image" src="https://github.com/user-attachments/assets/18594f9d-4668-41aa-872f-938bf4024d88" />


## Overview
A defensive security monitoring utility that drops hidden "canary" files into sensitive target directories. It utilizes low-level operating system file system events to watch for unauthorized modifications, rewrites, or deletions typical of ransomware encryption sweeps.

## Installation
1. Install dependencies:
   ```bash
   pip install -r requirements.txt


python canary_monitor.py --path ./target_directory
