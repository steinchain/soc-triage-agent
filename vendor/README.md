# Vendored: Open Agent Runtime

[Open Agent Runtime](https://github.com/steinchain/open-agent-runtime) (MIT) is
not published to npm, and its built output is not in its repository. These are
its packages as `pnpm pack` made them, so `npm ci` installs them with no
registry and no build step. `package.json` points at them with `file:`.

Built 2026-12-21 from commit `5f9e859553a15dc7e6327b6086a9eb0c4047bb15`, on
the runtime's `main`.

| File | SHA-256 |
|---|---|
| `cintelisai-agent-spec-0.1.0.tgz` | `ee2e0e9669644b0bda9d3e0dc50cba6e626dd1f9520e838753679c666ec596f0` |
| `cintelisai-agent-runtime-0.1.0.tgz` | `9348af93d891b897c48eda28d648018999cb80c285011070a1ee809b1770bf13` |
| `cintelisai-agent-bedrock-0.1.0.tgz` | `f8f58099e8103e4916e2695899c835e26c5b474aee4261de6bb78804c7b0aff9` |

`SHA256SUMS` holds the same hashes, and CI checks the tarballs against it.

At that commit the runtime's own suite passed (49 tests across its five
packages) and `pnpm audit` found nothing. It is the first commit where the
runtime does not run a tool call that the model's answer cut off.

## To update

In a checkout of the runtime at the commit you want:

```bash
pnpm install && pnpm -r run build && pnpm test
for p in spec runtime bedrock; do pnpm --dir packages/$p pack --pack-destination <this folder>; done
```

Then record the commit and the new hashes here, run `npm install`, `npm test`
and `npm audit` in this repository, and have the change reviewed: this is the
agent's loop and its only path to the model.

Replace these with registry versions, pinned exactly, once the packages are
published.
