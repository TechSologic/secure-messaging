import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { test } from 'node:test'

const workspace = resolve(process.env.MESSAGING_WORKSPACE ?? '..')
const { chromium } = createRequire(resolve(workspace, 'consent-key-management/package.json'))('playwright-core')
const { build } = createRequire(resolve(workspace, 'client/package.json'))('esbuild')

for (const deployment of ['managed', 'node']) {
  const root = resolve(workspace, deployment === 'node' ? 'unolock-federated-node-public/client' : 'client')
  test(deployment + ' | Chromium Safe and Drop attachments, portable files and proof bytes', async t => {
    const drop = createRequire(resolve(root, 'eyesonly/package.json'))
    const bundle = await build({
      bundle: true, platform: 'browser', write: false, tsconfig: resolve(root, 'tsconfig.json'),
      entryPoints: ['interop/page.js'], alias: { 'host-client': root,
        'drop-package': drop.resolve('@techsologic/secure-messaging') },
      nodePaths: [resolve(root, 'node_modules')], target: 'es2022'
    })
    const browser = await chromium.launch()
    t.after(() => browser.close())
    const page = await browser.newPage({ locale: 'cs-CZ' })
    await page.route('**/*', route => route.request().url() === 'https://local.invalid/'
      ? route.fulfill({ contentType: 'text/html', body: '<html></html>' }) : route.abort())
    await page.goto('https://local.invalid/')
    await page.addScriptTag({ content: bundle.outputFiles[0].text })
    assert.equal(await page.evaluate(() => globalThis.compare()), true)
  })
}
