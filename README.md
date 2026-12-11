# GOD-SCAN
A Termux based all-in-one security toolkit with a local web interface, built for cyber security learning, authorised penetration testing, and network analysis. It starts a local server on your phone and gives you a browser-based dashboard with five tools: an APK secret scanner, a website scanner, a Firebase Realtime Database rules checker, a network scanner, and a website port scanner.
![Have a look👀](.//Screenshot_2026-05-24-13-26-02-261_com.termux-edit.jpg) 

## 📌 About The Tool

**STRANGER** (`stranger.py`) is a Python/Flask tool for Termux. On first run it installs everything it needs, starts a local web server, and opens a clean dashboard in your browser - no manual setup, no command-line flags to remember.

## 🎯 What's Inside

- **SCAN APK** - finds Firebase URLs, API keys, tokens and private keys hidden inside an APK file
- **SCAN WEBSITES** - finds hardcoded secrets, detects the tech stack (CMS, CAPTCHA, CDN, language, etc.), gathers site info (linked apps, downloadable files, social links, contact details), and discovers admin panels across 10,000+ common paths - single site or up to 25 at once
- **FIREBASE RULES CHECK** - read-only audit of a Firebase Realtime Database's root and common paths for public read access
- **NETWORK SCANNER** - scans nearby Wi-Fi networks with signal strength, or discovers devices on your own network
- **WEBSITE PORT SCANNER** - finds a site's IP, scans 100 common ports, and reports open/closed status with the service and banner on each

## ⚙️ How It Works

1. **Auto setup** - checks and installs required Python packages (`flask`, `requests`, `certifi`) and Termux packages (`iproute2`, `nmap`) automatically.
2. **Local server** - starts a Flask server on `127.0.0.1:8080` and prints the link in the terminal.
3. **Dashboard** - open the link in any browser on the same device to use all five tools through a clean UI, with results shown in Scan / Results / Info tabs.
4. **Everything runs locally** - all scanning happens inside this Termux process; nothing is sent to any third-party server.

## ✨ Features

- Quick Mode (~450 paths) and Deep Mode (13,000+ paths) for website admin-panel discovery, with a live progress bar you can stop at any time
- Custom path tester - check any single path instantly
- Critical-first sorting on secrets and admin-panel results, with a status-code filter
- Technology/stack detection table (CMS, language, CAPTCHA, CDN/security, JS framework, analytics)
- Batch scanning of multiple websites with a dropdown to switch between results
- Report Owner button - pre-fills an email or SMS draft with a short, readable summary so you can report a finding responsibly in one tap
- Own-network device discovery using `nmap -sn -v` when available, with a built-in Python fallback
- Colour-coded terminal output for every scan, alongside the browser UI

## 📥 Installation

```
pkg update && pkg upgrade
```

```
pkg install git python
```

```
git clone https://github.com/kittensecteam/YOUR-REPO-NAME.git
```

```
cd YOUR-REPO-NAME
```

```
python3 stranger.py
```

> The first run takes a little longer because it installs the required packages. Open the link it prints (`http://127.0.0.1:8080`) in your browser.

## 🛠️ Notes on Specific Tools

- **Nearby Wi-Fi scanning** needs the separate **Termux:API** app (from F-Droid or Google Play) installed and granted Location permission - this is an Android requirement, not something this tool can work around.
- **Own-network scanning** only finds devices that respond to a ping or have a common port open; some routers block device-to-device traffic ("client/AP isolation"), which can make it show fewer devices than are actually connected.
- **Port and admin-path scanning** only send plain connection requests (the same kind a browser makes) - no exploits, no login attempts, no bypassing anything.
- **Firebase checks are read-only** - the tool never downloads, displays, or edits a project's actual data.

## ⚠️ Limitations

- This tool does **not** make you 100% anonymous - logins, cookies, browser fingerprint and device identity can still reveal you
- A Deep Mode website scan (13,000+ paths) can take several minutes depending on the target's response time
- Batch scanning is capped at 25 websites, with at most 2 scanned at the same time to avoid overloading any single server
- Technology detection and info gathering are based on publicly visible headers and page content - results are only as accurate as what a site chooses to expose

## 🛑 Disclaimer

This tool is made for **educational purposes and authorised testing only**. Only scan systems, networks and devices that you own or have written permission to test. The developer is not responsible for any misuse or damage caused by this tool.

<div align="center">

![Have a look👀](.//Screenshot_2026-05-24-13-26-02-261_com.termux-edit.jpg) 

### 🛡️ Cybersecurity Researcher • Ethical Hacker • Security Explorer • Open Source Developer

<br>

<a href="https://github.com/kittensecteam">
<img src="https://img.shields.io/badge/GitHub-181717?style=for-the-badge&logo=github&logoColor=white"/>
</a>

<a href="https://www.instagram.com/ceo.kittensec">
<img src="https://img.shields.io/badge/Instagram-E4405F?style=for-the-badge&logo=instagram&logoColor=white"/>
</a>

<a href="https://x.com/thebaidar">
<img src="https://img.shields.io/badge/X-000000?style=for-the-badge&logo=x&logoColor=white"/>
</a>

<a href="https://www.facebook.com/share/1JbumLyrUs/">
<img src="https://img.shields.io/badge/Facebook-1877F2?style=for-the-badge&logo=facebook&logoColor=white"/>
</a>

<a href="https://whatsapp.com/channel/0029VbBHZK35fM5TATDGil3o">
<img src="https://img.shields.io/badge/WhatsApp-25D366?style=for-the-badge&logo=whatsapp&logoColor=white"/>
</a>

<br><br>

<img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=600&size=24&duration=3500&pause=1200&color=808080&center=true&vCenter=true&width=900&lines=Cybersecurity+Researcher;Ethical+Hacker;Penetration+Tester;Python+Developer;Open+Source+Developer;Bug+Bounty+Learner;OSINT+Researcher;Always+Learning+New+Things..." alt="Typing SVG"/>

</div>
