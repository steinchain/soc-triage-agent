# Vendored: Open Agent Runtime

[Open Agent Runtime](https://github.com/steinchain/open-agent-runtime) (MIT) is
not published to npm, and its built output is not in its repository. These are
its packages as `pnpm pack` made them, so `npm ci` installs them with no
registry and no build step. `package.json` points at them with `file:`.

Built 2026-12-21 from commit `1c5e2528b755c55e43e776c2398e620895c114e3`
(branch `feat/bedrock-provider`, not yet merged to `main` there).

| File | SHA-256 |
|---|---|
| `cintelisai-agent-spec-0.1.0.tgz` | `ee2e0e9669644b0bda9d3e0dc50cba6e626dd1f9520e838753679c666ec596f0` |
| `cintelisai-agent-runtime-0.1.0.tgz` | `9555d82743e1dea56e30eee7c54f9bd4418a25537180b8b01fee76431ba66203` |
| `cintelisai-agent-bedrock-0.1.0.tgz` | `600a7ffd3173b84d7c9db9ec5c614ee50c4b35e47f2116d0547a282bc3724447` |

`SHA256SUMS` holds the same hashes, and CI checks the tarballs against it.

At that commit the runtime's own suite passed (46 tests across its five
packages) and `pnpm audit` found nothing.

## To update

In a checkout of the runtime at the commit you want:

```bash
pnpm install && pnpm -r run build && pnpm test
for p in spec runtime bedrock; do pnpm --dir packages/$p pack --pack-destination <this folder>; done
```

Then record the commit and the new hashes here, run `npm install`, `npm test`
and `npm audit` in `triage-agent/`, and have the change reviewed: this is the
agent's loop and its only path to the model.

Replace these with registry versions, pinned exactly, once the packages are
published.
