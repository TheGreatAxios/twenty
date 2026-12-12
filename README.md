# twenty.sh

Turn agent artifacts and notes into durable applications for humans.

## Install

```sh
brew install TheGreatAxios/tap/twenty
```

## Quick Start

```sh
twenty dev
twenty login https://portal.example.com
twenty push ./dist --slug hello
twenty sign hello --ttl 30d
```

## Reference

Run `twenty --help` for all commands and flags, or `twenty --llms` for machine-readable command documentation.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
