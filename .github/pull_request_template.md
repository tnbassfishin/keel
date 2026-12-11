## Summary
<!-- Describe what this PR changes and why. -->

## Security & Bitcoin Safety Checklist
- [ ] No plaintext mnemonics, private keys, or secrets logged, stored unencrypted, or transmitted off-device
- [ ] All satoshi & fiat conversions use strict integer/regex validation (`<= 21,000,000 BTC`, no scientific notation)
- [ ] Any new HTML rendering escapes untrusted strings via `escapeHtml()`
- [ ] `npm test`, `npm run build`, and `npm run test:e2e` all pass locally
- [ ] No Cloudflare dependencies or unpinned third-party scripts introduced
