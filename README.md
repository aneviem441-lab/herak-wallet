# Herak Wallet

Self-custody TON web wallet supporting **W5 (v5r1)** (default) and **v4R2** contracts, with full **TON Connect 2026.05.18** support.

- **Live URL:** https://herak-wallet.vercel.app
- **HTTP Bridge:** https://connect.ton.org/bridge
- **Network:** TON Mainnet (`-239`)

## TON Connect Features

- `SessionCrypto` X25519 NaCl box end-to-end encryption via `@tonconnect/protocol`
- Universal link (`https://herak-wallet.vercel.app/?v=2&...`) and unified deep link (`tc://?v=2&...`)
- App manifest validation + domain-binding rules (`spec/manifest.md`, `spec/connect.md`)
- `ton_addr` + `ton_proof` Ed25519 ownership proof
- `sendTransaction` (atomic multi-message external BoC, up to 255 messages on W5 v5r1 / 4 on v4R2)
- `signData` (`text`, `binary`, `cell` with CRC-32 schema hash and TEP-81 DNS wire format)
- Multi-session management with `last_event_id` SSE reconnect and bidirectional `disconnect`

## Development

```bash
npm install
npm run typecheck
npm test
npm run build
```

## License

Licensed under the Apache License, Version 2.0. See [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).
