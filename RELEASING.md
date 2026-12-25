# Releasing Secure Messaging

The [release workflow](https://github.com/TechSologic/secure-messaging/blob/main/.github/workflows/release.yml) publishes
`@techsologic/secure-messaging` from [TechSologic/secure-messaging](https://github.com/TechSologic/secure-messaging).
Prereleases use `next`. Stable releases use `latest`. A manual run validates
the package without publishing.

## Prepare a version

Update `package.json` and `package-lock.json` together. Commit the source and
review the [CI run](https://github.com/TechSologic/secure-messaging/actions/workflows/ci.yml)
for that commit. The build generates `dist/` from TypeScript. When adding a module
or public guide, review the package inventory in `scripts/pack-release.mjs`.

Run the same checks locally with Node.js 24 and npm.

```sh
node scripts/check-release.mjs
node --test scripts/check-*.test.mjs
npm ci --ignore-scripts
npm test
node scripts/pack-release.mjs
```

The pack step inspects the archive and imports every public entry point from
a clean installation. Integration checks against application checkouts are
described in the [repository](https://github.com/TechSologic/secure-messaging/blob/main/interop/README.md).

## Configure publishing

Restrict the GitHub `npm` environment to tags matching `v*`. Enable releases with
the repository variable `NPM_PUBLISH_ENABLED=true`. Configure npm trusted
publishing for `TechSologic/secure-messaging`, workflow `release.yml` and
environment `npm`.

Only `v0.1.0-beta.1` can use the initial publication path. For that tag, set
`NPM_BOOTSTRAP_ENABLED=true` and place a short-lived npm publishing token in
the `npm` environment secret `NPM_BOOTSTRAP_TOKEN`. After publication, remove
the secret, revoke the token and remove the bootstrap variable. Subsequent
releases use GitHub Actions OIDC.

## Publish and verify

Push the matching `v<version>` tag on the approved commit. The validation job
checks the tag and lockfile, runs the suite, builds the archive and records its
SHA-256 digest. The publishing job confirms that the public source tag resolves
to the same commit, verifies the downloaded artifact and publishes it with provenance.

Compare the workflow artifact with the registry tarball and confirm the
distribution tag before updating consumers.

```sh
version=$(node -p 'require("./package.json").version')
npm view "@techsologic/secure-messaging@$version" dist.integrity dist.attestations
npm view @techsologic/secure-messaging dist-tags --json
mkdir -p .release/registry
file=$(npm pack "@techsologic/secure-messaging@$version" --silent --ignore-scripts --pack-destination .release/registry)
sha256sum ".release/registry/$file"
```

Stop the rollout if the digests differ. A published version cannot be reused.
