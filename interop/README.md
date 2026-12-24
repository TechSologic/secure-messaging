# Application comparison tests

The standalone package suite runs with `npm test`. These additional checks use source checkouts and synthetic messages. They do not start an account, contact a production service or require user data.

Set `MESSAGING_WORKSPACE` to the directory containing `client`, `serviceWorker`, `server/safe-server`, `consent-key-management` and `unolock-federated-node-public`. It defaults to the parent of the library. Install the host dependencies and the Chromium build for the workspace's Playwright version.

- `npm run test:hosts` loads both Safe and Drop client pairs, both workers and server codecs. It exercises real signing, verification, portable files, commands, greetings, multipart uploads, worker key handoff and envelope retries. The node check also covers the notification sender and report fingerprint. The Chromium tests use real FileReader and the browser Buffer implementation with network requests intercepted locally.
- `npm run test:historical` reads source at the two pinned revisions from the managed client Git checkout and installs the locked Noble and Base64 dependencies in isolated temporary directories with lifecycle scripts disabled. The test uses the current Angular runtime. npm can use its cache or fetch missing packages from the configured registry.

## Fixed inputs

`test/fixtures/messages.json` contains a signed inbox header, a signed portable file and an anonymous two-part upload from client revision `21999a7c`. The Safe and Drop services use Noble 0.4.1 and 0.3.1 respectively. `test/fixtures/single.json` uses revision `1ecec5c0` with Noble 0.4.0 for an untyped header and unversioned single-IV attachment. The deterministic recipient test seed consists of 64 bytes of value 7. It protects only synthetic data. The fixture checks consume the saved bytes directly.

The historical runner does not overwrite fixtures. When creating a new fixture set in an empty test directory, `SAVE_FIXTURES=1` and `SAVE_SINGLE_FIXTURE=1` enable exclusive creation. Fresh encryption uses randomized ciphertext. Compare content, field selection, authenticators and reader behaviour across seals. Compare exact bytes for retries of the same preparation.
