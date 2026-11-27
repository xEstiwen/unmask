# Changelog

## 0.1.0 - 2026-11-27

First release.

- layered static decoding: -EncodedCommand, FromBase64String (also gzip and deflate), XOR byte arrays, character codes, string concatenation, backtick escapes
- indicators (URL, IPv4, domain) from every layer, defanged by default
- text and JSON output, nothing is executed or fetched
