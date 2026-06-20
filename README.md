# Bitcoin Puzzle Key Finder

A Go tool for participating in the [Bitcoin Puzzle challenges](https://privatekeys.pw/puzzles/bitcoin-puzzle-tx) — 160 wallets whose private keys are constrained to known ranges, where finding the key is the intended goal.

## How it works

1. Prompts for a wallet number (1–160)
2. Loads the target Hash160 from `data/hash160s.json` and the key range from `data/ranges.json`
3. Loads previously searched intervals from `data/progress_<N>.json` (if any) and draws random start points only from the uncovered regions
4. Spawns one goroutine per CPU core; each worker holds a batch of 1024 consecutive public keys and advances them in lockstep using incremental affine point addition with a single batched modular inversion (Montgomery's trick) per step — no full scalar multiplication per key
5. On interrupt (Ctrl+C), saves the covered intervals to `data/progress_<N>.json` so the next run skips already-searched regions
6. On match, writes the private key to `found_key_<hash160prefix>.txt`

## Prerequisites

- Go 1.18 or higher
- Data files in `data/`: `hash160s.json`, `ranges.json` (included in the repo)

## Usage

Run from the project root directory (data files are resolved relative to the working directory):

```bash
./bitcoin_finder
```

Enter a wallet number between 1 and 160 when prompted. Press **Ctrl+C** to stop and save progress.

## Build

**Linux:**
```bash
go build -o bitcoin_finder .
```

**Windows cross-compile (from Linux/WSL with native Go):**
```bash
GOOS=windows GOARCH=amd64 go build -o bitcoin_finder.exe .
```

> **WSL note:** the Windows `go.exe` (under `/mnt/c/Program Files/Go`) cannot lock files on the Linux filesystem. Use a native Linux Go toolchain (e.g. `mise install go@1.22`) for builds inside WSL.

## Run tests

```bash
go test ./...
```

The test suite verifies that the batched affine pipeline produces byte-identical Hash160 values to the reference scalar-multiplication path, catching silent math bugs.

## Data files (`data/`)

| File | Description |
|---|---|
| `hash160s.json` | Array of hex-encoded Hash160 targets, one per wallet (primary input) |
| `ranges.json` | Array of `{min, max}` hex-bounded key ranges, aligned 1-to-1 with `hash160s.json` |
| `wallets.json` | Array of Bitcoin addresses (fallback; conversion path not implemented) |
| `progress_<N>.json` | Searched intervals for wallet N — auto-created, not committed |
