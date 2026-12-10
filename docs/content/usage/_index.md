+++
title = "Installation"
description = "Installation options and build requirements for smugglex"
+++

## Homebrew

```bash
brew install hahwul/smugglex/smugglex
```

## Cargo

```bash
cargo install smugglex
```

## Snap

```bash
snap install smugglex
```

## Nix

```bash
nix profile install github:hahwul/smugglex
```

## Binary Download

Download a prebuilt binary from [GitHub Releases](https://github.com/hahwul/smugglex/releases).

## Build from Source

Building from source requires Rust 1.88 or later.

```bash
git clone https://github.com/hahwul/smugglex
cd smugglex
cargo install --path .
```

## Verify

```bash
smugglex --version
```
