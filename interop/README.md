# Application comparison tests

The standalone package suite runs with `npm test`. These additional checks use source checkouts and synthetic messages. They do not start an account, contact a production service or require user data.

Set `MESSAGING_WORKSPACE` to the directory containing `client`, `serviceWorker`, `server/safe-server`, `consent-key-management` and `unolock-federated-node-public`. It defaults to the parent of the library. Install the host dependencies and the Chromium build for the workspace's Playwright version.

`npm run test:hosts` loads both Safe and Drop client pairs, both workers and server codecs. It exercises real signing, verification, portable files, commands, greetings, multipart uploads, worker key handoff and envelope retries. The node check also covers the notification sender and report fingerprint. The Chromium tests use real FileReader and the browser Buffer implementation with network requests intercepted locally.

## Fixed inputs

`test/fixtures/messages.json` contains a signed inbox header, a signed portable file and an anonymous two-part upload. The recipient test seed consists of 64 bytes of value 7. These public test inputs protect only synthetic data. The standalone suite opens the saved bytes directly, including the second attachment part as an authenticated key-selection sample.

The application comparisons generate fresh ciphertext. Compare content, field selection, authenticators and reader behaviour across seals. Compare exact bytes for retries of the same preparation.
