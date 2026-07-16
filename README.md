# 📦 Certbot Domain Bundler
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-blue?logo=github)](https://github.com/sponsors/kevinveenbirkenbach) [![Patreon](https://img.shields.io/badge/Support-Patreon-orange?logo=patreon)](https://www.patreon.com/c/kevinveenbirkenbach) [![Buy Me a Coffee](https://img.shields.io/badge/Buy%20me%20a%20Coffee-Funding-yellow?logo=buymeacoffee)](https://buymeacoffee.com/kevinveenbirkenbach) [![PayPal](https://img.shields.io/badge/Donate-PayPal-blue?logo=paypal)](https://s.veen.world/paypaldonate)


**Certbot Domain Bundler** automates the creation of Let's Encrypt certificates for multiple domains using SANs (Subject Alternative Names).  
It intelligently groups domains and supports both DNS and webroot challenges.

---

## 🚀 Installation

You can install **Certbot Domain Bundler** easily using [Kevin's Package Manager (pkgmgr)](https://github.com/kevinveenbirkenbach/package-manager):

```bash
pkgmgr install certbundle
```

After installation, usage instructions are available via:

```bash
certbundle --help
```

---

## 🛠 Features

- Group multiple domains into a single SAN certificate
- Supports DNS-01 and HTTP-01 (webroot) ACME challenges
- Control DNS propagation wait time
- Wildcard domain support
- Test mode for Let's Encrypt staging environment
- Fully customizable via CLI parameters

---

## 📜 License

This project is licensed under the **MIT License**.

---

## 👤 Author

Developed by **Kevin Veen-Birkenbach**  
🌐 [https://www.veen.world](https://www.veen.world)
