# Evidence images and proofs

Captured on 2026-12-29 from the live pages they show, or produced by the tool that made them. Each
image is referenced with a caption in [STATE_AND_EVIDENCE.md](../STATE_AND_EVIDENCE.md), which also
gives the URL behind it so the claim can be re-checked against the live source.

| File | What it is | Page or source | Captured |
|---|---|---|---|
| `ci-run-main.png` | CI on `main` at `e9905da`, green | https://github.com/zopair/SENTINEL/actions/runs/52385754785 | 2026-12-29 00:27 EET |
| `conformance-report.png` | The ACS audit-record suite's result matrix | https://github.com/zopair/SENTINEL/blob/conformance/acs-audit-record-suite-20261228/conformance/acs_audit/REPORT.md | 2026-12-29 00:27 EET |
| `container-package.png` | The container package and its digest | https://github.com/zopair/SENTINEL/pkgs/container/sentinel | 2026-12-29 00:27 EET |
| `mcp-registry-record.png` | The MCP registry record for the server | https://registry.modelcontextprotocol.io/v0/servers/io.github.zopair%2Fsentinel/versions/1.0.0-rc.1 | 2026-12-29 00:27 EET |
| `bitcoin-block-982056.png` | Bitcoin block 982,056, confirmed | https://blockstream.info/block/000000000000000000021da5af977b6c9fdf045032d5a6b909854c156aff238e | 2026-12-29 00:32 EET |
| `bitcoin-block-982056-merkle-root.png` | The same block's hash and merkle root | same page, scrolled | 2026-12-29 00:32 EET |
| `sentinel-priority-manifest.txt` | The priority-date manifest, as stamped and unedited | generated 2026-12-28T19:27:00Z | file added 2026-12-29 |
| `sentinel-priority-manifest.txt.ots` | OpenTimestamps proof for that manifest | upgraded on 2026-12-28; Bitcoin attestation at block 982056 | file added 2026-12-29 |

The proof file's own SHA-256 is
`0569a5dd19e0810ba9e374c9ad8f533e4e9ab7d526707e5b6adee1af9ae81f0c`. It stamps
`sentinel-priority-manifest.txt`, committed here exactly as it was stamped and unedited, with
SHA-256 `df79521aba8b10fd45a9593ec53adbb7c4a9ca58848fc235c797c9022ec63d2e`, so the proof can be
re-verified end to end from this repository.

A screenshot shows the page as it rendered at that moment. It is not evidence that the underlying
claim holds; the bundle, the verifier, the digests and the proof are. The images exist so a reader
can see what the numbers refer to without signing in anywhere.
