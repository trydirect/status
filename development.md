## Docker buildx quick reference

Use this to publish the same multi-platform image variants that CI builds for the
`dev` branch:

```bash
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  --build-context stacker=./stacker \
  --build-arg CONFIG_CONTRACT="$(jq -c . config_contract.json)" \
  -f Dockerfile.prod \
  -t trydirect/status:unstable \
  -t trydirect/status:latest \
  --push \
  .
```

`CONFIG_CONTRACT` is required (the build fails without it): the image's
`my.stacker.config_contract` label carries the contract, and an empty label
would desync it from the bundled `config_contract.json`.

> **Any other build pipeline must pass the same argument.** That includes the
> external ARM build: since the builder stage rejects a missing
> `CONFIG_CONTRACT`, a pipeline that does not pass
> `--build-arg CONFIG_CONTRACT="$(jq -c . config_contract.json)"` will fail
> at build time (deliberately — an empty label would desync the two contract
> channels).

This requires a sibling checkout at `../stacker` because `Cargo.toml` includes
local path dependencies from that repository.

If you only want to validate the multi-platform build locally without pushing,
replace `--push` with `--output=type=oci,dest=./status-multiarch.tar`.
