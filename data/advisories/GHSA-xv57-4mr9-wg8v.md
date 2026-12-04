---
id: GHSA-xv57-4mr9-wg8v
cve: CVE-2025-55173
published: 2025-08-29T21:59:55Z
source: https://github.com/advisories/GHSA-xv57-4mr9-wg8v
license: CC-BY-4.0 (GitHub Advisory Database)
---
# Next.js Content Injection Vulnerability for Image Optimization

A vulnerability in **Next.js Image Optimization** has been fixed in **v15.4.5** and **v14.2.31**. The issue allowed attacker-controlled external image sources to trigger file downloads with arbitrary content and filenames under specific configurations. This behavior could be abused for phishing or malicious file delivery.

All users relying on `images.domains` or `images.remotePatterns` are encouraged to upgrade and verify that external image sources are strictly validated.

More details at [Vercel Changelog](https://vercel.com/changelog/cve-2025-55173)

